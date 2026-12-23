"""Deployment guard tests that do not require a Docker daemon."""
import ast
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from contextlib import ExitStack
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("production_deployment", ROOT / "deploy/docker-production-inbound/manage.py")
DEPLOY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DEPLOY)


class ProductionDeploymentTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        self.answers = self.root / "answers.env"
        self.values = {"HOST_STATE_DIR":str(self.root / "state"), "HOST_SECRETS_DIR":str(self.root / "secrets"),
                       "HOST_TLS_DIR":str(self.root / "pki"), "COMPOSE_PROJECT_NAME":"sfss-production-test"}
        self.write_answers()

    def tearDown(self):
        self.directory.cleanup()

    def write_answers(self):
        self.answers.write_text("".join(f"{key}={value}\n" for key,value in self.values.items()))

    def sso_answers(self, **extra):
        """对接独立部署的 Keycloak：issuer、回调地址、客户端密钥文件（0600）。"""
        secret = self.root / "sso-client-secret"
        secret.write_text("0123456789abcdef0123456789abcdef\n")
        secret.chmod(0o600)
        rules = self.root / "production.yar"
        rules.write_text("rule empty { condition: false }\n")
        self.values.update({
            "SFSS_RELEASE_ID": "rel-2026.11.25-01", "SFSS_BOOTSTRAP_ADMINS": "ops-admin",
            "SFSS_ADMIN_SOURCE_CIDRS": "10.20.10.0/24", "SFSS_YARA_RULES": str(rules),
            "SFSS_AUTH_BACKEND": "oidc",
            "SFSS_SSO_ISSUER_URL": "https://sso.test.internal/realms/sfss",
            "SFSS_SSO_CLIENT_SECRET_SOURCE": str(secret),
            "SFSS_SSO_REDIRECT_URIS": ",".join(
                f"https://{role}.test.internal:{port}/v1/auth/sso/callback"
                for role, port in (("green", 8443), ("red", 8444), ("admin", 8445))),
            "GREEN_HOSTNAME": "green.test.internal", "RED_HOSTNAME": "red.test.internal",
            "ADMIN_HOSTNAME": "admin.test.internal"})
        self.values.update(extra)
        self.write_answers()

    def tls_tree(self):
        tls = Path(self.values["HOST_TLS_DIR"])
        for role, names in DEPLOY.TLS_FILES.items():
            (tls / role).mkdir(parents=True, exist_ok=True)
            for name in names:
                (tls / role / name).write_text(f"{role}/{name}\n")
        return tls

    def test_embedded_helper_scripts_are_valid_python(self):
        """manage.py 把辅助脚本作为字符串交给一次性容器执行；任何一处语法错误都只会在部署时才出现。"""
        scripts = []
        for node in ast.walk(ast.parse((ROOT / "deploy/docker-production-inbound/manage.py").read_text())):
            if not isinstance(node, ast.Assign) or len(node.targets) != 1 or not isinstance(node.targets[0], ast.Name):
                continue
            if not node.targets[0].id.startswith("script"):
                continue
            try:
                value = ast.literal_eval(node.value)
            except (ValueError, TypeError):
                continue
            if isinstance(value, str):
                scripts.append(value)
        self.assertGreaterEqual(len(scripts), 7)
        for script in scripts:
            compile(script, "<manage.py helper>", "exec")

    def test_deployment_does_not_run_an_identity_server(self):
        """Keycloak 独立部署：编排里不得有身份服务，部署工具也不锁定、不构建其镜像。"""
        package = ROOT / "deploy/docker-production-inbound"
        compose = (package / "compose.yaml").read_text()
        services = compose[compose.index("services:"):compose.index("\nnetworks:")]
        names = {match.group(1) for match in re.finditer(r"(?m)^  ([a-z][a-z0-9-]*):\s*$", services)}
        self.assertEqual({"core", "blue", "green", "red", "admin", "landing", "updater", "clamav", "minio"}, names)
        source = (package / "manage.py").read_text()
        for forbidden in ("keycloak-1", "keycloak-data", "SSO_IMAGE", "lock-sso", "SSO_ADMIN_PASSWORD", "KEYCLOAK_TLS_PORT"):
            self.assertNotIn(forbidden, source, forbidden)
        self.assertNotIn("sso", DEPLOY.TLS_FILES)
        self.assertFalse((package / "Dockerfile.sso").exists())

    def test_sso_issuer_is_an_external_https_realm(self):
        self.sso_answers()
        deployment = DEPLOY.Deployment(self.answers)
        self.assertEqual(("https://sso.test.internal/realms/sfss", "sso.test.internal"), DEPLOY._sso_issuer(deployment.values))
        for issuer in ("https://sso.test.internal:8443/realms/sfss", "https://sso.corp.example/realms/Corp-IdP",
                       "https://sso.corp.example:8446/realms/sfss"):
            with self.subTest(issuer=issuer):
                self.sso_answers(SFSS_SSO_ISSUER_URL=issuer)
                self.assertEqual(issuer, DEPLOY.Deployment(self.answers).sso_settings()["issuer"])
        deployment = DEPLOY.Deployment(self.answers)
        for issuer in ("http://sso.test.internal/realms/sfss", "https://sso.test.internal", "https://sso.test.internal/realms/",
                       "https://admin:s3cret@sso.test.internal/realms/sfss", "https://127.0.0.1/realms/sfss",
                       "https://sso.test.internal/realms/sfss?x=1", "https://sso.test.internal:99999/realms/sfss", ""):
            with self.subTest(issuer=issuer), self.assertRaisesRegex(ValueError, "SFSS_SSO_ISSUER_URL"):
                deployment.values["SFSS_SSO_ISSUER_URL"] = issuer
                deployment.sso_settings()

    def test_sso_settings_reject_inexact_callbacks_and_weak_client_secret(self):
        self.sso_answers()
        deployment = DEPLOY.Deployment(self.answers)
        settings = deployment.sso_settings()
        self.assertEqual(("https://sso.test.internal/realms/sfss", "sfss-web", 3),
                         (settings["issuer"], settings["client_id"], len(settings["redirect_uris"])))
        secret = Path(self.values["SFSS_SSO_CLIENT_SECRET_SOURCE"])
        for content, mode, message in ((" " * 20 + "short" + " " * 20 + "\n", 0o600, "at least 32"), ("x" * 40 + "\n", 0o644, "mode 0600"),
                                       ("with spaces and long enough to pass the length check\n", 0o600, "non-space")):
            with self.subTest(content=content, mode=oct(mode)):
                secret.write_text(content); secret.chmod(mode)
                with self.assertRaisesRegex(ValueError, message):
                    deployment.sso_settings()
        for path_value in ("relative/secret", str(self.root / "missing-secret")):
            with self.subTest(path=path_value), self.assertRaisesRegex(ValueError, "absolute path|unavailable"):
                deployment.values["SFSS_SSO_CLIENT_SECRET_SOURCE"] = path_value
                deployment.sso_settings()
        secret.write_text("0123456789abcdef0123456789abcdef\n"); secret.chmod(0o600)
        deployment.values["SFSS_SSO_CLIENT_SECRET_SOURCE"] = str(secret)
        for invalid in ("https://*.test.internal/v1/auth/sso/callback",
                        "http://green.test.internal:8443/v1/auth/sso/callback",
                        "https://green.test.internal:8443/v1/auth/sso/callback?extra",
                        "https://green.test.internal:8443/v1/auth/sso/callback,https://green.test.internal:8443/v1/auth/sso/callback"):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "exact HTTPS"):
                deployment.values["SFSS_SSO_REDIRECT_URIS"] = invalid
                deployment.sso_settings()
        deployment.values["SFSS_SSO_REDIRECT_URIS"] = "https://green.test.internal:8443/v1/auth/sso/callback"
        self.assertEqual(["https://green.test.internal:8443/v1/auth/sso/callback"],
                         deployment.sso_settings()["redirect_uris"])

    def test_compose_env_holds_no_secrets_or_host_only_paths(self):
        self.sso_answers()
        deployment, lock = self.locked_deployment()
        compose = deployment.compose_env.read_text()
        for forbidden in ("TRUSTED_CA_FILE", "SFSS_", "0123456789abcdef", "SSO_ADMIN_PASSWORD", "COMPOSE_PROFILES=sso"):
            self.assertNotIn(forbidden, compose, forbidden)
        self.assertEqual(0o600, deployment.compose_env.stat().st_mode & 0o777)
        ids = {lock[name]: lock[name + "_ID"] for name in ("PYTHON_IMAGE", "NGINX_IMAGE", "CLAMAV_IMAGE")}
        with patch.object(DEPLOY, "run", side_effect=lambda args, **kw: ids[args[3]]):
            deployment.lock()
            deployment.compose_env.write_text(compose.replace("sfss-production-test", "other-project"))
            with self.assertRaisesRegex(ValueError, "compose.env differs"):
                deployment.lock()

    def prepare_fixture(self, **extra):
        self.sso_answers(**extra)
        tls = self.tls_tree()
        enterprise = self.root / "enterprise-ca.pem"
        enterprise.write_text("-----BEGIN CERTIFICATE-----\nMIIB-enterprise\n-----END CERTIFICATE-----\n")
        self.values["TRUSTED_CA_FILE"] = str(enterprise)
        self.write_answers()
        deployment, lock = self.locked_deployment()
        lock["python"] = "3.12.12"
        deployment.save_lock(lock)
        base = "".join(f"-----BEGIN CERTIFICATE-----\nBASE-{n}\n-----END CERTIFICATE-----\n" for n in range(12))
        def fake(args, **kwargs):
            # 交给容器执行的脚本文本先在本地编译：语法错误在这里暴露，而不是等到部署时。
            if "python" in args and "-c" in args:
                compile(args[args.index("-c") + 1], "<manage.py helper>", "exec")
            if args[-2:-1] == ["cat"]:
                return base
            if any("print(json.dumps(result" in str(item) for item in args):
                return "{}"
            return ""
        return deployment, lock, fake, base, tls

    def test_prepare_builds_core_trust_bundle_and_provisions_client_secret(self):
        deployment, lock, fake, base, tls = self.prepare_fixture()
        previous_umask = os.umask(0o077)       # 调用方带限制性文件掩码时，证书目录仍必须能被服务账号进入
        try:
            with patch.object(deployment, "lock", return_value=lock), patch.object(DEPLOY, "run", side_effect=fake) as prepare_run:
                self.assertEqual("ok", deployment.prepare()["status"])
        finally:
            os.umask(previous_umask)
        with patch.object(deployment, "lock", return_value=lock), patch.object(DEPLOY, "run", side_effect=fake) as run:
            # 封存清单覆盖信任包，并以核心的服务身份校验 TLS 文件
            deployment.seal_configuration()
            deployment.validate_configuration_seal()
        config = deployment.config
        bundle = (config / "core-ca-bundle.pem").read_text()
        self.assertEqual(13, bundle.count("-----BEGIN CERTIFICATE-----"))
        self.assertLess(bundle.index("BASE-11"), bundle.index("MIIB-enterprise"))   # 系统根证书在前，企业 CA 在后
        self.assertEqual(0o644, (config / "core-ca-bundle.pem").stat().st_mode & 0o777)
        core_env = (config / "core.env").read_text()
        self.assertIn("SSL_CERT_FILE=/etc/sfss/core-ca-bundle.pem\n", core_env)
        self.assertIn("SFSS_SSO_ISSUER_URL=https://sso.test.internal/realms/sfss\n", core_env)
        self.assertIn("\nSFSS_DEV_TOKENS_ENABLED=false\n", core_env)
        self.assertIn("\nSFSS_LOCAL_CREDENTIALS=\n", core_env)
        self.assertNotIn("SFSS_SSO_ALLOW_INSECURE_ENDPOINT", core_env)
        for role in ("green", "red", "admin"):
            rendered = (config / f"{role}.conf").read_text()
            self.assertEqual(1, rendered.count(f"server_name {role}.test.internal;"))
            # 门户页面在本网关域名的根路径上，不再按 /green、/red、/admin 这样的路径区分。
            self.assertIn(f"location = / {{ limit_except GET {{ deny all; }} include /etc/nginx/sfss-in-{role}-proxy.inc; }}", rendered)
            self.assertNotIn(f"^/({role}|", rendered)
            self.assertIn("access_log off;", rendered)
            self.assertIn("listen 8443 ssl http2;", rendered)
            forwarded = (config / f"sfss-in-{role}-proxy.inc").read_text()
            # 门户可能发布在非 443 端口：必须透传浏览器的原始 Host，否则 SSO 回调地址会丢端口
            self.assertIn("proxy_set_header X-Forwarded-Host $http_host;", forwarded)
            self.assertNotIn("X-Forwarded-Host $host;", forwarded)
        self.assertIn("ssl_crl /etc/sfss/tls/client-ca.crl.pem;", (config / "blue.conf").read_text())
        for name in ("blue/client-ca.crl.pem", "green/blue-ca.pem"):
            self.assertTrue((deployment.state / "tls" / name).exists(), name)
        for role in DEPLOY.TLS_FILES:
            self.assertEqual(0o755, (deployment.state / "tls" / role).stat().st_mode & 0o777, role)
        self.assertFalse((deployment.state / "tls" / "sso").exists())
        helper = next(call.args[0] for call in prepare_run.call_args_list if any("sso-client-secret-source" in str(item) for item in call.args[0]))
        self.assertIn(f"type=bind,src={Path(self.values['SFSS_SSO_CLIENT_SECRET_SOURCE'])},dst=/sso-client-secret-source,readonly", helper)
        self.assertEqual([("--user", "10001:10001")] * 2,
                         [(call.args[0][call.args[0].index("--user")], call.args[0][call.args[0].index("--user") + 1])
                          for call in run.call_args_list if any("Path('/tls')" in str(item) for item in call.args[0])])
        inventory = json.loads((config / "deployment.lock.json").read_text())
        self.assertIn("core-ca-bundle.pem", inventory)
        self.assertEqual(0o600, (config / "deployment.lock.json").stat().st_mode & 0o777)
        self.assertTrue(all("cat" in call.args[0] for call in prepare_run.call_args_list if "ca-certificates.crt" in call.args[0]))

    def test_the_same_kit_renders_an_outbound_deployment_from_the_answers_file(self):
        """同一个部署包按应答文件里的方向渲染。缺省仍是入站（已有部署的答案文件不必改动）；写成 outbound 时容器内的
        路径、蓝区主机名、网关模板与代理片段、项目名、镜像前缀、备份目录全部换成出站的；写错方向直接拒绝。"""
        deployment, lock, fake, _base, _tls = self.prepare_fixture(SFSS_DEPLOYMENT_MODE="outbound")
        with patch.object(deployment, "lock", return_value=lock), patch.object(DEPLOY, "run", side_effect=fake):
            self.assertEqual("ok", deployment.prepare()["status"])
        config = deployment.config
        core_env = dict(line.split("=", 1) for line in (config / "core.env").read_text().splitlines())
        self.assertEqual(("outbound", "/srv/sfss-outbound", "/run/credentials/sfss-outbound/manifest-hmac",
                          "/run/credentials/sfss-outbound/smtp-password", "local"),
                         (core_env["SFSS_DEPLOYMENT_MODE"], core_env["SFSS_DATA_DIR"], core_env["SFSS_MANIFEST_HMAC_KEY_FILE"],
                          core_env["SFSS_SMTP_PASSWORD_FILE"], core_env["SFSS_STORAGE_BACKEND"]))
        for role in ("green", "red", "admin"):
            rendered = (config / f"{role}.conf").read_text()
            self.assertEqual(1, rendered.count(f"server_name {role}.test.internal;"))
            self.assertIn(f"location = / {{ limit_except GET {{ deny all; }} include /etc/nginx/sfss-out-{role}-proxy.inc; }}", rendered)
            self.assertIn("location = /__heartbeat {", rendered)                      # 区域网关心跳：出站网关同样要有
            forwarded = (config / f"sfss-out-{role}-proxy.inc").read_text()
            self.assertIn("proxy_pass https://172.29.10.10:8443;", forwarded)
            self.assertIn("proxy_set_header X-Forwarded-Host $http_host;", forwarded)  # 发布端口不丢，SSO 回调才对得上
            self.assertFalse((config / f"sfss-in-{role}-proxy.inc").exists())
        blue = (config / "blue.conf").read_text()
        self.assertIn("server unix:/run/sfss-outbound/core.sock;", blue)
        self.assertIn("location = /v1/admin/clamav/database {", blue)                 # 离线病毒库上传与入站一致
        red = (config / "red.conf").read_text()
        self.assertIn("location ~ ^/v1/outbound/[^/]+/cancel-scan$", red)            # 上传者可以“停止扫描”
        self.assertNotIn("^/v1/objects/", red)
        self.assertIn("location = /v1/integrations/approval-connector/callback", (config / "admin.conf").read_text())
        self.assertIn("location ~ ^/v1/outbound/[^/]+/download$", (config / "green.conf").read_text())   # 绿区下载已放行的外发文件
        self.assertNotIn("^/v1/uploads", (config / "green.conf").read_text())                             # 绿区不上传
        items = deployment.compose_items(lock)
        self.assertEqual(("/srv/sfss-outbound", "/run/sfss-outbound", "/run/credentials/sfss-outbound",
                          "blue-out-sfss.internal", "sfss-out"),
                         tuple(items[name] for name in ("CONTAINER_DATA_DIR", "CONTAINER_RUN_DIR", "CONTAINER_SECRETS_DIR",
                                                        "BLUE_COMMON_NAME", "PROXY_INC_PREFIX")))
        self.assertEqual(("sfss-outbound-production:rel-2026.11.25-01", "/var/backups/sfss-outbound",
                          "sfss-production-test"), (deployment.profile["project"] + ":rel-2026.11.25-01",
                                                    deployment.profile["backup_dir"], deployment.values["COMPOSE_PROJECT_NAME"]))
        # compose.yaml 与入口脚本按这些变量取容器内的路径（缺省值是入站的）
        compose = (ROOT / "deploy/docker-production-inbound/compose.yaml").read_text()
        for variable in ("CONTAINER_DATA_DIR", "CONTAINER_RUN_DIR", "CONTAINER_SECRETS_DIR", "BLUE_COMMON_NAME", "PROXY_INC_PREFIX"):
            self.assertIn("${" + variable + ":-", compose)
        self.assertNotRegex(compose, r"target: /srv/sfss-inbound\n")
        entrypoint = (ROOT / "deploy/docker-production-inbound/core-entrypoint.py").read_text()
        self.assertIn('os.environ.get("SFSS_DEPLOYMENT_MODE", "inbound")', entrypoint)
        # 入口脚本与方向档案对容器内目录的约定必须一致：双向不带方向后缀（核心要求套接字直接位于 /run/sfss）。
        self.assertIn('SUFFIX = "" if MODE == "bidirectional" else f"-{MODE}"', entrypoint)
        self.assertIn('f"/run/sfss{SUFFIX}/core.sock"', entrypoint)
        self.assertIn('Path(f"/run/credentials/sfss{SUFFIX}")', entrypoint)
        self.assertIn('Path(f"/run/sfss{SUFFIX}")', entrypoint)
        self.assertIn('os.environ.get("SFSS_DATA_DIR", f"/srv/sfss{SUFFIX}")', entrypoint)
        self.assertEqual(1, entrypoint.count("{MODE}"))                       # 模式只用来拼这个后缀，别处不再直接拼路径
        for mode in ("inbound", "outbound", "bidirectional"):
            suffix = "" if mode == "bidirectional" else f"-{mode}"
            profile = DEPLOY.direction_profile(mode)
            self.assertEqual((f"/srv/sfss{suffix}", f"/run/sfss{suffix}", f"/run/credentials/sfss{suffix}"),
                             (profile["data_dir"], profile["run_dir"], profile["secrets_dir"]), mode)
        # 方向写错直接拒绝；缺省是入站；默认项目名随方向
        self.values.pop("COMPOSE_PROJECT_NAME")
        self.values["SFSS_DEPLOYMENT_MODE"] = "sideways"
        self.write_answers()
        with self.assertRaisesRegex(ValueError, "SFSS_DEPLOYMENT_MODE must be inbound, outbound or bidirectional"):
            DEPLOY.Deployment(self.answers)
        self.values["SFSS_DEPLOYMENT_MODE"] = "outbound"
        self.write_answers()
        self.assertEqual(("sfss-outbound-production", "/run/sfss-outbound"),
                         (DEPLOY.Deployment(self.answers).values["COMPOSE_PROJECT_NAME"], DEPLOY.Deployment(self.answers).run_dir))
        self.values.pop("SFSS_DEPLOYMENT_MODE")
        self.write_answers()
        self.assertEqual(("sfss-inbound-production", "inbound"),
                         (DEPLOY.Deployment(self.answers).values["COMPOSE_PROJECT_NAME"], DEPLOY.Deployment(self.answers).direction))

    def test_the_same_kit_renders_a_bidirectional_deployment_with_both_directions_on_one_core(self):
        """双向：一个核心承载两个方向（方案见 docs/BIDIRECTIONAL_DEPLOYMENT_PLAN.md）。容器内的目录不带方向后缀
        （核心要求套接字直接位于 /run/sfss）；三份区域网关配置是入站与出站两套路由的并集；管理台多两个回传路径；
        必须在应答文件里显式接受统一故障域，否则渲染时就拒绝。"""
        deployment, lock, fake, _base, _tls = self.prepare_fixture(SFSS_DEPLOYMENT_MODE="bidirectional",
                                                                    SFSS_ACCEPT_UNIFIED_FAULT_DOMAIN="yes")
        with patch.object(deployment, "lock", return_value=lock), patch.object(DEPLOY, "run", side_effect=fake):
            self.assertEqual("ok", deployment.prepare()["status"])
        config = deployment.config
        core_env = dict(line.split("=", 1) for line in (config / "core.env").read_text().splitlines())
        self.assertEqual(("bidirectional", "/srv/sfss", "/run/credentials/sfss/manifest-hmac",
                          "/run/credentials/sfss/smtp-password", "yes"),
                         (core_env["SFSS_DEPLOYMENT_MODE"], core_env["SFSS_DATA_DIR"], core_env["SFSS_MANIFEST_HMAC_KEY_FILE"],
                          core_env["SFSS_SMTP_PASSWORD_FILE"], core_env["SFSS_ACCEPT_UNIFIED_FAULT_DOMAIN"]))
        joined = "\n".join(core_env.values())
        self.assertNotIn("sfss-inbound", joined)
        self.assertNotIn("sfss-outbound", joined)
        self.assertNotIn("sfss-in-", joined)
        self.assertNotIn("sfss-out-", joined)
        for role in ("green", "red", "admin"):
            rendered = (config / f"{role}.conf").read_text()
            self.assertEqual(1, rendered.count(f"server_name {role}.test.internal;"))
            self.assertIn(f"location = / {{ limit_except GET {{ deny all; }} include /etc/nginx/sfss-bi-{role}-proxy.inc; }}", rendered)
            self.assertIn("location = /__heartbeat {", rendered)                      # 区域网关心跳：双向网关同样要有
            forwarded = (config / f"sfss-bi-{role}-proxy.inc").read_text()
            self.assertIn("proxy_pass https://172.29.10.10:8443;", forwarded)
            self.assertIn("proxy_set_header X-Forwarded-Host $http_host;", forwarded)  # 发布端口不丢，SSO 回调才对得上
            self.assertFalse((config / f"sfss-in-{role}-proxy.inc").exists())
            self.assertFalse((config / f"sfss-out-{role}-proxy.inc").exists())
        green, red, admin = ((config / f"{role}.conf").read_text() for role in ("green", "red", "admin"))
        # 绿区：传入的上传路由，加外发的下载与待我审批（绿区是外发文件落地的一侧）
        for route in ("location ~ ^/v1/uploads$", "location ~ ^/v1/uploads/[^/]+/complete$", "location ~ ^/v1/objects/[^/]+$",
                      "location ~ ^/v1/objects/[^/]+/cancel-scan$", "location ~ ^/v1/outbound/[^/]+/download$",
                      "location ~ ^/v1/approvals/pending$", "location ~ ^/v1/outbound/[^/]+/decision$"):
            self.assertIn(route, green)
        self.assertNotIn("location ~ ^/v1/objects/[^/]+/download$", green)             # 传入的文件在红区下载
        # 红区：传入的下载路由，加外发的提交路由；审批路径照出站系统放行，能不能处理由核心判定
        for route in ("location ~ ^/v1/objects/[^/]+/download$", "location ~ ^/v1/uploads$",
                      "location ~ ^/v1/outbound/[^/]+/cancel-scan$", "location ~ ^/v1/approvals/pending$"):
            self.assertIn(route, red)
        self.assertNotIn("location ~ ^/v1/outbound/[^/]+/download$", red)              # 外发的文件在绿区下载
        for callback in ("approval-connector", "wecom"):
            self.assertIn(f"location = /v1/integrations/{callback}/callback", admin)   # 两个回传路径都在管理面
        blue = (config / "blue.conf").read_text()
        self.assertIn("server unix:/run/sfss/core.sock;", blue)
        self.assertIn("location = /v1/admin/clamav/database {", blue)                 # 离线病毒库上传与单向部署一致
        items = deployment.compose_items(lock)
        self.assertEqual(("/srv/sfss", "/run/sfss", "/run/credentials/sfss", "blue-bi-sfss.internal", "sfss-bi"),
                         tuple(items[name] for name in ("CONTAINER_DATA_DIR", "CONTAINER_RUN_DIR", "CONTAINER_SECRETS_DIR",
                                                         "BLUE_COMMON_NAME", "PROXY_INC_PREFIX")))
        profile = deployment.profile
        self.assertEqual(("sfss-bidirectional-production", "/var/backups/sfss-bidirectional", "blue-core-bidirectional.conf",
                          "sfss-bidirectional.env.example", "bi"),
                         (profile["project"], profile["backup_dir"], profile["blue_template"], profile["env_example"], profile["short"]))
        self.assertTrue((DEPLOY.REPO / "deploy" / profile["env_example"]).is_file())
        self.assertTrue(all((DEPLOY.REPO / "deploy/nginx" / (role + profile["template_suffix"])).is_file()
                            for role in ("green", "red", "admin")))
        # 没有显式接受统一故障域：渲染时就说清楚，不等到核心启动后才拒绝
        self.values.pop("SFSS_ACCEPT_UNIFIED_FAULT_DOMAIN")
        deployment, lock, fake, _base, _tls = self.prepare_fixture(SFSS_DEPLOYMENT_MODE="bidirectional")
        self.assertFalse(deployment.accepts_unified_fault_domain())
        # 夹具的目录在上一次 prepare 之后已经存在（prepare 只在全新的目录上跑），所以这里只跑渲染。
        with patch.object(deployment, "lock", return_value=lock), patch.object(DEPLOY, "run", side_effect=fake):
            with self.assertRaisesRegex(ValueError, "must accept that explicitly"):
                deployment.render(lock)
        for accepted in ("1", "true", "YES", " yes "):                              # 与核心的判断同一套写法
            self.values["SFSS_ACCEPT_UNIFIED_FAULT_DOMAIN"] = accepted
            self.write_answers()
            self.assertTrue(DEPLOY.Deployment(self.answers).accepts_unified_fault_domain(), accepted)

    def test_an_outbound_deployment_provisions_the_approval_connector_link_from_the_answers(self):
        """接了审批连接器的出站部署：三个 PEM 取自应答文件、放进秘密目录（核心本来就只读挂载它，不新增挂载），
        两把 HMAC 密钥由 prepare 生成，容器内的路径与证书摘要写进核心配置。不接连接器时配置里没有任何连接器设置；
        入站部署不允许接；给了一半直接拒绝。"""
        relay = {}
        for key, name in (("APPROVAL_RELAY_CA_FILE", "relay-ca.pem"), ("APPROVAL_RELAY_CLIENT_CERT", "relay-client.pem"),
                          ("APPROVAL_RELAY_CLIENT_KEY", "relay-client-key.pem")):
            file = self.root / name
            file.write_text(f"-----BEGIN CERTIFICATE-----\n{name}\n-----END CERTIFICATE-----\n")
            relay[key] = str(file)
        relay["SFSS_APPROVAL_RELAY_URL"] = "https://connector.test.internal:8443/v1/notifications"
        deployment, lock, fake, _base, _tls = self.prepare_fixture(SFSS_DEPLOYMENT_MODE="outbound", **relay)
        self.assertTrue(deployment.relay_enabled())
        with patch.object(deployment, "lock", return_value=lock), patch.object(DEPLOY, "run", side_effect=fake) as run:
            self.assertEqual("ok", deployment.prepare()["status"])
        helper = next(call.args[0] for call in run.call_args_list if any("approval-relay-ca.pem" in str(item) for item in call.args[0]))
        script_text = helper[helper.index("-c") + 1]
        self.assertIn("if True:\n # 审批连接器链路", script_text)                  # 占位符已替换；脚本本身由夹具编译过
        self.assertNotIn("RELAY", script_text)
        for key, name in DEPLOY.RELAY_FILES.items():
            self.assertIn(f"type=bind,src={relay[key]},dst=/approval-relay/{name},readonly", helper)      # 只读挂进一次性容器
        core_env = dict(line.split("=", 1) for line in (deployment.config / "core.env").read_text().splitlines())
        secrets = "/run/credentials/sfss-outbound/"
        self.assertEqual(("https://connector.test.internal:8443/v1/notifications", secrets + "approval-relay-ca.pem",
                          secrets + "approval-relay-client.pem", secrets + "approval-relay-client-key.pem",
                          secrets + "approval-submit-hmac", secrets + "approval-callback-hmac", "10", "300"),
                         (core_env["SFSS_APPROVAL_RELAY_URL"], core_env["SFSS_APPROVAL_RELAY_CA_FILE"],
                          core_env["SFSS_APPROVAL_RELAY_CLIENT_CERT"], core_env["SFSS_APPROVAL_RELAY_CLIENT_KEY"],
                          core_env["SFSS_APPROVAL_RELAY_SUBMIT_HMAC_KEY_FILE"], core_env["SFSS_APPROVAL_RELAY_CALLBACK_HMAC_KEY_FILE"],
                          core_env["SFSS_APPROVAL_RELAY_TIMEOUT_SECONDS"], core_env["SFSS_APPROVAL_CALLBACK_MAX_SKEW_SECONDS"]))
        self.assertEqual(DEPLOY.sha(Path(relay["APPROVAL_RELAY_CA_FILE"])), core_env["SFSS_APPROVAL_RELAY_CA_SHA256"])
        self.assertEqual(DEPLOY.sha(Path(relay["APPROVAL_RELAY_CLIENT_CERT"])), core_env["SFSS_APPROVAL_RELAY_CLIENT_CERT_SHA256"])
        self.assertNotIn("SFSS_APPROVAL_RELAY_CLIENT_KEY_SHA256", core_env)                      # 私钥不留摘要
        self.assertNotIn("BEGIN CERTIFICATE", "\n".join(core_env.values()))                         # 应答里的路径不进配置
        self.assertNotRegex("\n".join(core_env), r"/home/|/tmp/")
        # 不接连接器的出站部署：配置里没有任何连接器设置（样例里的占位不会漏进来）
        for key in relay:
            self.values.pop(key, None)
        deployment, lock, fake, _base, _tls = self.prepare_fixture(SFSS_DEPLOYMENT_MODE="outbound")
        self.assertFalse(deployment.relay_enabled())
        with patch.object(deployment, "lock", return_value=lock), patch.object(DEPLOY, "run", side_effect=fake) as run:
            deployment.render(lock)
        self.assertNotIn("SFSS_APPROVAL_RELAY_", (deployment.config / "core.env").read_text())
        self.assertFalse(any("dst=/approval-relay/" in str(item) for call in run.call_args_list for item in call.args[0]))   # 不挂 PEM
        # 入站不允许接（没有外发申请就没有审批通知）；双向可以接。三个 PEM 与地址必须一起给；应答里自带的路径不能覆盖部署包的决定
        self.sso_answers(SFSS_DEPLOYMENT_MODE="inbound", **relay)
        with self.assertRaisesRegex(ValueError, "outbound or bidirectional deployment"):
            DEPLOY.Deployment(self.answers).relay_enabled()
        self.sso_answers(SFSS_DEPLOYMENT_MODE="bidirectional", SFSS_ACCEPT_UNIFIED_FAULT_DOMAIN="yes", **relay)
        self.assertTrue(DEPLOY.Deployment(self.answers).relay_enabled())
        self.values.pop("APPROVAL_RELAY_CLIENT_KEY")                                  # 夹具的应答值是累积的：这里去掉一个再写
        self.sso_answers(SFSS_DEPLOYMENT_MODE="outbound")
        with self.assertRaisesRegex(ValueError, "APPROVAL_RELAY_CLIENT_KEY and SFSS_APPROVAL_RELAY_URL together"):
            DEPLOY.Deployment(self.answers).relay_enabled()
        self.values["APPROVAL_RELAY_CLIENT_KEY"] = relay["APPROVAL_RELAY_CLIENT_KEY"]
        for extra, message in ((dict(relay, SFSS_APPROVAL_RELAY_CA_FILE="/etc/sfss/pki/elsewhere.pem"),
                                "deployment invariant cannot be overridden: SFSS_APPROVAL_RELAY_CA_FILE"),
                               (dict(relay, SFSS_APPROVAL_RELAY_SUBMIT_HMAC_KEY="s" * 32),
                                "unsupported outbound setting: SFSS_APPROVAL_RELAY_SUBMIT_HMAC_KEY")):
            with self.subTest(extra=extra):
                for key in ("SFSS_APPROVAL_RELAY_CA_FILE", "SFSS_APPROVAL_RELAY_SUBMIT_HMAC_KEY"):
                    self.values.pop(key, None)                                     # 夹具的应答值是累积的：每个子用例从干净的状态开始
                deployment, lock, fake, _base, _tls = self.prepare_fixture(SFSS_DEPLOYMENT_MODE="outbound", **extra)
                with patch.object(deployment, "lock", return_value=lock), patch.object(DEPLOY, "run", side_effect=fake):
                    with self.assertRaisesRegex(ValueError, message):
                        deployment.render(lock)                                                  # 原始密钥值与自带路径永远不行

    def test_render_refuses_plaintext_identity_provider_and_unrelated_portal_hostname(self):
        deployment, lock, fake, base, tls = self.prepare_fixture()
        with patch.object(deployment, "lock", return_value=lock), patch.object(DEPLOY, "run", side_effect=fake):
            deployment.prepare()
            for key, value, message in (("SFSS_SSO_ALLOW_INSECURE_ENDPOINT", "true", "over HTTPS"),
                                        ("GREEN_HOSTNAME", "other.test.internal", "SFSS_SSO_REDIRECT_URIS"),
                                        ("GREEN_HOSTNAME", "sso.test.internal", "SFSS_SSO_REDIRECT_URIS"),
                                        # 身份源的域名不得与门户或入口重名
                                        ("SFSS_SSO_ISSUER_URL", "https://green.test.internal/realms/sfss", "identity provider hostname must differ"),
                                        ("SFSS_SSO_ISSUER_URL", "http://sso.test.internal/realms/sfss", "SFSS_SSO_ISSUER_URL")):
                original = deployment.values.get(key)
                deployment.values[key] = value
                try:
                    with self.subTest(key=key, value=value), self.assertRaisesRegex(ValueError, message):
                        deployment.render(lock)
                finally:
                    if original is None:
                        deployment.values.pop(key, None)
                    else:
                        deployment.values[key] = original
        self.values["SFSS_SSO_CLIENT_SECRET_SOURCE"] = str(self.root / "missing-secret")
        self.write_answers()
        with self.assertRaisesRegex(ValueError, "unavailable"):
            DEPLOY.Deployment(self.answers).render(lock)
        self.values["SFSS_SSO_CLIENT_SECRET_SOURCE"] = str(self.root / "sso-client-secret")
        self.write_answers()
        Path(self.values["SFSS_SSO_CLIENT_SECRET_SOURCE"]).chmod(0o644)
        with self.assertRaisesRegex(ValueError, "mode 0600"):
            DEPLOY.Deployment(self.answers).render(lock)

    def test_prepare_rejects_malformed_enterprise_ca_bundle(self):
        for number, content in enumerate(("not a certificate", "-----BEGIN CERTIFICATE-----\nA\n", "x" * 10, "")):
            with self.subTest(content=content[:24]):
                self.values["HOST_STATE_DIR"] = str(self.root / f"state-{number}")
                self.values["HOST_SECRETS_DIR"] = str(self.root / f"secrets-{number}")
                deployment, lock, fake, base, tls = self.prepare_fixture()
                Path(self.values["TRUSTED_CA_FILE"]).write_text(content)
                with patch.object(deployment, "lock", return_value=lock), patch.object(DEPLOY, "run", side_effect=fake):
                    with self.assertRaisesRegex(ValueError, "PEM bundle|expected system CA"):
                        deployment.prepare()
        self.values["HOST_STATE_DIR"] = str(self.root / "state-relative")
        self.values["HOST_SECRETS_DIR"] = str(self.root / "secrets-relative")
        unused, lock, fake, base, tls = self.prepare_fixture()
        self.values["TRUSTED_CA_FILE"] = "relative/ca.pem"
        self.write_answers()
        deployment = DEPLOY.Deployment(self.answers)
        with patch.object(deployment, "lock", return_value=lock), patch.object(DEPLOY, "run", side_effect=fake):
            with self.assertRaisesRegex(ValueError, "absolute path"):
                deployment.prepare()

    def test_initialize_creates_s3_buckets_before_the_first_fingerprint(self):
        self.sso_answers()                                   # initialize 需要完整的对接设置与管理来源网段
        deployment, unused = self.locked_deployment()
        recorded = {"status": "initialized", "recorded": True}
        for backend, expected in (("s3", True), ("local", False)):
            with self.subTest(backend=backend), patch.dict(deployment.values, {"SFSS_STORAGE_BACKEND": backend}), \
                 patch.object(deployment, "lock", return_value=unused), patch.object(deployment, "offline"), \
                 patch.object(deployment, "admin", return_value=recorded) as admin, \
                 patch.object(deployment, "create_s3_buckets") as buckets, \
                 patch.object(deployment, "fingerprint", return_value={"sha256": "f" * 64}) as fingerprint:
                result = deployment.operate("initialize")
            self.assertEqual(expected, buckets.called)
            calls = [call.args for call in admin.call_args_list]
            self.assertEqual(("initialize", "--data-dir", "/srv/sfss-inbound"), calls[0])
            # 全新部署把应答文件里的来源网段记入数据库（--initial 只在没有记录时写入），且在封存指纹之前完成
            self.assertEqual(("set-access-policy", "--data-dir", "/srv/sfss-inbound", "--initial",
                              "--management-cidrs", "10.20.10.0/24", "--landing-green-cidrs", "", "--landing-red-cidrs", "",
                              "--green-portal-cidrs", "", "--red-portal-cidrs", ""), calls[1])
            self.assertEqual(2, len(calls))
            fingerprint.assert_called_once()
            self.assertEqual(("f" * 64, True), (result["fingerprint"]["sha256"], result["access_policy"]["recorded"]))

    def access_policy_fixture(self):
        """一份已按应答文件渲染过配置的部署；数据库标记由各用例按需要创建（全新部署时还没有数据库）。"""
        deployment, lock, fake, base, tls = self.prepare_fixture()
        with patch.object(deployment, "lock", return_value=lock), patch.object(DEPLOY, "run", side_effect=fake):
            deployment.render(lock)
        return deployment, lock, fake

    @staticmethod
    def initialized(deployment):
        (deployment.state / "data").mkdir(parents=True)
        (deployment.state / "data" / "sfss.db").write_text("")

    @staticmethod
    def core_values(deployment):
        return dict(line.split("=", 1) for line in (deployment.config / "core.env").read_text().splitlines())

    def test_the_virus_scanning_grant_reaches_the_core_only_when_the_answers_state_it(self):
        """SFSS_ALLOW_CLAMAV_DISABLE 是部署级授权：应答文件里写了才进入核心的环境配置（并随之计入配置指纹）。
        授权只是允许管理员在管理台关闭病毒扫描，部署本身仍然以 ClamAV + YARA 启动。"""
        deployment, lock, fake = self.access_policy_fixture()
        self.assertNotIn("SFSS_ALLOW_CLAMAV_DISABLE", self.core_values(deployment))
        self.assertEqual("clamav,yara", self.core_values(deployment)["SFSS_SCANNERS"])
        self.values["SFSS_ALLOW_CLAMAV_DISABLE"] = "yes"
        deployment, lock, fake = self.access_policy_fixture()
        self.assertEqual({"SFSS_ALLOW_CLAMAV_DISABLE": "yes", "SFSS_SCANNERS": "clamav,yara"},
                         {key: self.core_values(deployment)[key] for key in ("SFSS_ALLOW_CLAMAV_DISABLE", "SFSS_SCANNERS")})

    def test_render_takes_the_access_policy_from_the_database_once_recorded(self):
        """渲染以数据库记录为准：应答文件里的来源网段只是全新部署的初始值；还没有数据库时（全新部署）仍用应答文件。"""
        deployment, lock, fake = self.access_policy_fixture()
        current = {"recorded": True, "management_source_cidrs": ["10.20.10.0/24"],
                   "landing_green_cidrs": ["10.10.0.0/16"], "landing_red_cidrs": ["10.20.0.0/16"]}
        deployment.values.update({"LANDING_DOMAIN": "entry.test.internal", "LANDING_PORT": "8446",
                                  "LANDING_GREEN_URL": "https://green.test.internal:8443/green",
                                  "LANDING_RED_URL": "https://red.test.internal:8444/red",
                                  "LANDING_ADMIN_URL": "https://admin.test.internal:8445/admin",
                                  "LANDING_GREEN_CIDRS": "10.10.0.0/16", "LANDING_RED_CIDRS": "10.20.0.0/16"})
        with patch.object(deployment, "lock", return_value=lock), patch.object(DEPLOY, "run", side_effect=fake), \
             patch.object(deployment, "admin", return_value=current) as admin:
            deployment.render(lock)                            # 全新部署阶段还没有数据库：不会去读记录
            admin.assert_not_called()
            self.assertEqual("10.20.10.0/24", self.core_values(deployment)["SFSS_ADMIN_SOURCE_CIDRS"])
            self.assertIn("10.10.0.0/16 green;", (deployment.config / "landing.conf").read_text())
            self.initialized(deployment)
            recorded = {**current, "management_source_cidrs": ["10.11.70.0/24", "10.13.13.156/32"],
                        "landing_green_cidrs": ["10.11.14.0/24"], "landing_red_cidrs": ["10.13.24.0/24"]}
            admin.return_value = recorded
            deployment.render(lock)
        self.assertEqual([("show-access-policy", "--data-dir", "/srv/sfss-inbound")], [call.args for call in admin.call_args_list])
        self.assertEqual("10.11.70.0/24,10.13.13.156/32", self.core_values(deployment)["SFSS_ADMIN_SOURCE_CIDRS"])
        gateway = (deployment.config / "admin.conf").read_text()
        self.assertIn("allow 10.11.70.0/24;", gateway)
        self.assertIn("allow 10.13.13.156/32;", gateway)
        self.assertNotIn("allow 10.20.10.0/24;", gateway)
        landing = (deployment.config / "landing.conf").read_text()
        self.assertIn("10.11.14.0/24 green;", landing)
        self.assertIn("10.13.24.0/24 red;", landing)
        self.assertIn("10.11.70.0/24 1;", landing)
        self.assertNotIn("10.10.0.0/16", landing)

    def test_render_installs_the_gateway_entrypoint_and_the_seal_covers_it(self):
        """渲染时把入口脚本放进配置目录（服务账号只读执行）；封存清单包含它，被改动或删除后预检拒绝启动。"""
        deployment, lock, fake = self.access_policy_fixture()
        script = deployment.config / "gateway-entrypoint.sh"
        (deployment.config / "core-ca-bundle.pem").write_text("placeholder written by prepare()\n")   # 封存清单要校验它
        self.assertEqual((ROOT / "deploy/docker-production-inbound/gateway-entrypoint.sh").read_bytes(), script.read_bytes())
        self.assertEqual(0o644, script.stat().st_mode & 0o777)
        with patch.object(DEPLOY, "run", return_value="{}"):
            deployment.seal_configuration()
            deployment.validate_configuration_seal()
            script.write_text("# tampered\n")
            with self.assertRaisesRegex(ValueError, "configuration or TLS artifacts changed"):
                deployment.validate_configuration_seal()
            script.unlink()
            with self.assertRaisesRegex(ValueError, "configuration or TLS artifacts changed"):
                deployment.validate_configuration_seal()

    def test_set_access_policy_validates_before_writing_then_re_renders(self):
        deployment, lock, fake = self.access_policy_fixture()
        self.initialized(deployment)
        current = {"recorded": True, "management_source_cidrs": ["10.20.10.0/24"], "landing_green_cidrs": [], "landing_red_cidrs": []}
        with patch.object(deployment, "lock", return_value=lock), patch.object(deployment, "offline"), \
             patch.object(deployment, "admin", return_value=current) as admin:
            for arguments, message in ((dict(management="0.0.0.0/0"), "all IPv4 or IPv6"),
                                       (dict(management="10.20.10.300"), "invalid network"),
                                       (dict(), "nothing to change")):
                with self.subTest(arguments=arguments), self.assertRaisesRegex(ValueError, message):
                    deployment.set_access_policy(**arguments)
            admin.assert_not_called()                          # 命令行上的值不合法：不碰数据库
            admin.return_value = {**current, "recorded": False}
            with self.assertRaisesRegex(ValueError, "deploy first"):
                deployment.set_access_policy(management="10.9.0.0/16")
        changed = {**current, "management_source_cidrs": ["10.11.70.0/24", "10.13.13.156/32"]}
        replies = iter([current, {"status": "updated", "access_policy": changed}, changed])
        with patch.object(deployment, "lock", return_value=lock), patch.object(deployment, "offline"), \
             patch.object(DEPLOY, "run", side_effect=fake), \
             patch.object(deployment, "admin", side_effect=lambda *args: next(replies)) as admin:
            result = deployment.set_access_policy(management="10.11.70.0/24, 10.13.13.156/32")
        calls = [call.args for call in admin.call_args_list]
        self.assertEqual(("set-access-policy", "--data-dir", "/srv/sfss-inbound", "--management-cidrs", "10.11.70.0/24,10.13.13.156/32"), calls[1])
        # 重新渲染时读取数据库记录：核心配置与网关白名单随之更新，与记录保持一致
        self.assertEqual("10.11.70.0/24,10.13.13.156/32", self.core_values(deployment)["SFSS_ADMIN_SOURCE_CIDRS"])
        self.assertIn("allow 10.13.13.156/32;", (deployment.config / "admin.conf").read_text())
        self.assertEqual({key: current[key] for key in ("management_source_cidrs", "landing_green_cidrs", "landing_red_cidrs")},
                         {key: result["before"][key] for key in ("management_source_cidrs", "landing_green_cidrs", "landing_red_cidrs")})
        self.assertEqual(([], []), (result["before"]["green_portal_cidrs"], result["before"]["red_portal_cidrs"]))   # 这一版之前的记录没有门户名单：读出来是空名单
        self.assertTrue((Path(result["snapshot"]) / "config" / "core.env").is_file())

    def test_portal_source_lists_are_enforced_by_the_zone_gateways(self):
        """各门户允许访问的来源网段：渲染进绿区、红区网关（名单 + 服务器自己的地址，其余来源拒绝），蓝区与管理台不变；
        名单为空时不放任何限制。改名单只带给出的那一项，其余三个名单保持不变；回滚时五个名单全部写回。"""
        deployment, lock, fake = self.access_policy_fixture()
        self.initialized(deployment)
        current = {"recorded": True, "management_source_cidrs": ["10.20.10.0/24"], "landing_green_cidrs": [], "landing_red_cidrs": [],
                   "green_portal_cidrs": [], "red_portal_cidrs": []}
        deployment.values.update({"BIND_ADDRESS": "10.13.21.143", "GATEWAY_SUBNET": "172.29.10.0/24"})
        changed = {**current, "green_portal_cidrs": ["10.10.0.0/16"], "red_portal_cidrs": ["10.30.0.0/16", "10.11.24.0/24"]}
        replies = iter([current, {"status": "updated", "access_policy": changed}, changed])
        with patch.object(deployment, "lock", return_value=lock), patch.object(deployment, "offline"), \
             patch.object(DEPLOY, "run", side_effect=fake), patch.object(deployment, "admin", side_effect=lambda *args: next(replies)) as admin:
            result = deployment.set_access_policy(green_portal="10.10.0.0/16", red_portal="10.30.0.5/24, 10.11.24.0/24")
        self.assertEqual(("set-access-policy", "--data-dir", "/srv/sfss-inbound", "--green-portal-cidrs", "10.10.0.0/16",
                          "--red-portal-cidrs", "10.30.0.0/24,10.11.24.0/24"), admin.call_args_list[1].args)    # 主机位已规范化；另外三个名单不传
        green, red = (deployment.config / "green.conf").read_text(), (deployment.config / "red.conf").read_text()
        own = "    allow 10.13.21.143/32;\n    allow 172.29.10.1/32;\n    allow 127.0.0.1/32;\n    deny all;\n"
        self.assertIn("    allow 10.10.0.0/16;\n" + own, green)                     # 名单在前，服务器自己的地址在后，最后拒绝其余来源
        self.assertIn("    allow 10.30.0.0/16;\n    allow 10.11.24.0/24;\n" + own, red)
        for config in (green, red):
            # 紧跟 listen 之后：server 级规则被所有没有自带规则的 location 继承；心跳 location 自己的 allow 不受影响
            self.assertRegex(config, r"listen 8443 ssl http2;\n    # 门户访问来源白名单[^\n]*\n    # [^\n]*\n    allow ")
            self.assertLess(config.index("    deny all;"), config.index("location = /__heartbeat"))   # 在任何 location 之前，整站生效
            self.assertEqual(1, config.count("    deny all;"))
            self.assertIn("    location = /__heartbeat {\n", config)
            self.assertNotIn("::1", config)                                             # 门户只监听 IPv4，不需要 IPv6 回环
        for name in ("blue.conf", "admin.conf"):                                     # 蓝区与管理台不碰：它们有自己的规则
            self.assertNotIn("# 门户访问来源白名单", (deployment.config / name).read_text())
        self.assertEqual(["10.20.10.0/24"], result["before"]["management_source_cidrs"])
        # 服务器自己的地址与名单重复、或发布地址就是回环地址时，不重复写出同一行
        self.assertEqual(["10.11.14.0/24", "127.0.0.1/32", "172.29.10.1/32"],
                         deployment.portal_access_networks("green", {"GREEN_PORTAL_CIDRS": "10.11.14.0/24", "BIND_ADDRESS": "127.0.0.1",
                                                                     "GATEWAY_SUBNET": "172.29.10.0/24"}))
        # 清空名单 = 取消限制：网关配置里不再有这一段
        replies = iter([changed, {"status": "updated", "access_policy": current}, current])
        with patch.object(deployment, "lock", return_value=lock), patch.object(deployment, "offline"), \
             patch.object(DEPLOY, "run", side_effect=fake), patch.object(deployment, "admin", side_effect=lambda *args: next(replies)):
            deployment.set_access_policy(red_portal="", green_portal="")
        self.assertNotIn("门户访问来源白名单", (deployment.config / "red.conf").read_text())
        # 回滚把五个名单全部写回原值
        current.update({"green_portal_cidrs": ["10.10.0.0/16"], "red_portal_cidrs": ["10.30.0.0/16"]})
        replies = iter([current, {"status": "updated", "access_policy": current}, current])
        with patch.object(deployment, "lock", return_value=lock), patch.object(deployment, "offline"), \
             patch.object(DEPLOY, "run", side_effect=fake), patch.object(deployment, "admin", side_effect=lambda *args: next(replies)) as admin, \
             patch.object(deployment, "render", side_effect=ValueError("nginx -t failed")), self.assertRaisesRegex(ValueError, "rolled back"):
            deployment.set_access_policy(red_portal="10.31.0.0/16")
        self.assertEqual([call.args[0] for call in admin.call_args_list], ["show-access-policy", "set-access-policy", "set-access-policy"])
        self.assertEqual(("set-access-policy", "--data-dir", "/srv/sfss-inbound", "--management-cidrs", "10.20.10.0/24",
                          "--landing-green-cidrs", "", "--landing-red-cidrs", "", "--green-portal-cidrs", "10.10.0.0/16",
                          "--red-portal-cidrs", "10.30.0.0/16"), admin.call_args_list[-1].args)

    def test_one_landing_source_list_can_be_changed_on_its_own_and_keeps_the_other(self):
        """绿区、红区两个名单可以只改其中一个：没给出的那个沿用数据库里的现值，命令只带给出的那一项；
        重新渲染用的是合并后的两个名单（统一入口按来源网段决定把访客送到哪个门户）。"""
        deployment, lock, fake = self.access_policy_fixture()
        self.initialized(deployment)
        current = {"recorded": True, "management_source_cidrs": ["10.20.10.0/24"],
                   "landing_green_cidrs": ["10.10.0.0/16"], "landing_red_cidrs": ["10.20.0.0/16"]}
        changed = {**current, "landing_red_cidrs": ["10.30.0.0/16", "10.31.0.0/16"]}
        replies = iter([current, {"status": "updated", "access_policy": changed}, changed])
        rendered = {}                                       # 渲染那一刻用到的那份值（渲染结束后应答值恢复原样）
        with patch.object(deployment, "lock", return_value=lock), patch.object(deployment, "offline"), \
             patch.object(DEPLOY, "run", side_effect=fake), patch.object(deployment, "landing_enabled", return_value=True), \
             patch.object(DEPLOY, "landing_config", side_effect=lambda values, *_: rendered.update(values) or "landing {}"), \
             patch.object(deployment, "admin", side_effect=lambda *args: next(replies)) as admin:
            result = deployment.set_access_policy(landing_red="10.30.0.0/16, 10.31.0.0/16")
        self.assertEqual(("set-access-policy", "--data-dir", "/srv/sfss-inbound", "--landing-red-cidrs", "10.30.0.0/16,10.31.0.0/16"),
                         admin.call_args_list[1].args)                        # 只带给出的那一项
        self.assertEqual(("10.10.0.0/16", "10.30.0.0/16,10.31.0.0/16"),                       # 渲染用合并后的名单
                         (rendered["LANDING_GREEN_CIDRS"], rendered["LANDING_RED_CIDRS"]))
        self.assertEqual(["10.20.0.0/16"], result["before"]["landing_red_cidrs"])

    def test_set_access_policy_rolls_back_when_re_rendering_fails(self):
        deployment, lock, fake = self.access_policy_fixture()
        self.initialized(deployment)
        original = (deployment.config / "core.env").read_text()
        current = {"recorded": True, "management_source_cidrs": ["10.20.10.0/24"], "landing_green_cidrs": [], "landing_red_cidrs": []}
        calls = []
        def admin(*args):
            calls.append(args)
            if args[0] == "show-access-policy" and sum(1 for call in calls if call[0] == "show-access-policy") == 2:
                raise subprocess.CalledProcessError(125, "docker compose run")      # 重新渲染时读不到记录
            return current if args[0] == "show-access-policy" else {"status": "updated"}
        with patch.object(deployment, "lock", return_value=lock), patch.object(deployment, "offline"), \
             patch.object(DEPLOY, "run", side_effect=fake), patch.object(deployment, "admin", side_effect=admin):
            with self.assertRaisesRegex(ValueError, "rolled back \\(database record and rendered configuration restored\\)"):
                deployment.set_access_policy(management="10.9.0.0/16")
        # 数据库记录恢复原值，配置目录恢复快照：不会留下“数据库是新值、网关是旧值”的半成品
        self.assertEqual(("set-access-policy", "--data-dir", "/srv/sfss-inbound", "--management-cidrs", "10.20.10.0/24",
                          "--landing-green-cidrs", "", "--landing-red-cidrs", "", "--green-portal-cidrs", "", "--red-portal-cidrs", ""), calls[3])
        self.assertEqual(original, (deployment.config / "core.env").read_text())

    # ---- 原地升级：换发布包而不重置数据 ----------------------------------------------------------------

    def upgrade_fixture(self):
        """一个已部署并封存的发布包 A；candidate() 可以在同一份部署上写出任意多个候选发布包 B。"""
        deployment, lock, fake = self.access_policy_fixture()
        self.initialized(deployment)

        def document(letter):
            return {"Id": "sha256:" + letter * 64, "Os": "linux", "Architecture": "amd64", "Created": "2026-12-11T00:00:00Z",
                    "Config": {"Labels": {"qa.release": letter}}, "RootFS": {"Type": "layers", "Layers": []}}
        images = {"sfss-release/core:rel-a": document("1"), "sfss-release/core:rel-b": document("9"),
                  "sfss-release/updater:rel-a": document("2"), "sfss-release/updater:rel-b": document("2")}
        fingerprint = lambda reference: DEPLOY.Deployment.image_fingerprint(images[reference])
        first, second = "rel-2026.11.25-01", "rel-2026.12.11-99"       # 前者是应答文件里的发布编号：已部署的就是它
        installed = {"format": 1, "release_id": first, "source_sha256": "a" * 64, "python": "3.12.12",
                     "CORE_IMAGE": images["sfss-release/core:rel-a"]["Id"],
                     "CORE_IMAGE_FINGERPRINT": fingerprint("sfss-release/core:rel-a"),
                     "UPDATER_IMAGE": images["sfss-release/updater:rel-a"]["Id"],
                     "UPDATER_IMAGE_FINGERPRINT": fingerprint("sfss-release/updater:rel-a")}
        for name in ("PYTHON_IMAGE", "NGINX_IMAGE", "CLAMAV_IMAGE"):
            installed[name], installed[name + "_ID"] = lock[name], lock[name + "_ID"]
            installed[name + "_FINGERPRINT"] = name[0].lower() * 64
        released = {**installed, "release_id": second, "source_sha256": deployment.build_source_sha256(),
                    "CORE_IMAGE": images["sfss-release/core:rel-b"]["Id"],
                    "CORE_IMAGE_FINGERPRINT": fingerprint("sfss-release/core:rel-b"),
                    "CORE_IMAGE_REF": "sfss-release/core:rel-b", "UPDATER_IMAGE_REF": "sfss-release/updater:rel-b"}
        deployment.save_lock(installed)
        seal = {"compose.yaml": DEPLOY.sha(DEPLOY.HERE / "compose.yaml"), "core.env": "0" * 64}
        (deployment.config / "deployment.lock.json").write_text(json.dumps(seal))
        return SimpleNamespace(deployment=deployment, installed=installed, released=released, images=images, fake=fake,
                               seal=seal, first=first, second=second)

    @staticmethod
    def upgrade_patches(fixture, trace, backup, **behaviour):
        """升级用到的全部外部依赖的替身：Docker、一次性容器、备份、封存与预检。trace 按顺序记下每一步。"""

        def admin(*args):
            trace.append(("admin",) + args)
            if "admin" in behaviour: raise behaviour["admin"]
            return {"status": "ok"}

        def preflight():
            trace.append(("preflight",))
            return behaviour.get("preflight", {"status": "ok", "production_candidate": True})

        def inspected(reference):
            if reference not in fixture.images: raise ValueError(f"image is not available locally: {reference}")
            return fixture.images[reference]

        deployment = fixture.deployment
        return {
            "lock": patch.object(deployment, "lock", return_value=fixture.installed),
            "offline": patch.object(deployment, "offline"),
            "run": patch.object(DEPLOY, "run", side_effect=fixture.fake),
            "inspected": patch.object(deployment, "inspected", side_effect=inspected),
            "schema": patch.object(deployment, "image_schema_version", side_effect=behaviour.get("schema", [15, 15])),
            "export": patch.object(deployment, "export", side_effect=lambda *args: trace.append(("export",) + args) or backup),
            "fingerprint": patch.object(deployment, "fingerprint", side_effect=lambda: trace.append(("fingerprint",))),
            "preflight": patch.object(deployment, "preflight", side_effect=preflight),
            "admin": patch.object(deployment, "admin", side_effect=admin),
        }

    UPGRADE_FILES = ("images.lock.json", "compose.env", "core.env", "deployment.lock.json")

    def upgrade_files(self, deployment):
        return {name: (deployment.config / name).read_bytes() for name in self.UPGRADE_FILES}

    def candidate(self, name, released, **changes):
        """写一份候选发布包的镜像锁：同一个已部署的发布包可以面对多个候选。"""
        file = self.root / f"{name}.images.lock.json"
        file.write_text(json.dumps({**released, **changes}))
        return str(file), DEPLOY.sha(file)

    def test_upgrade_release_installs_the_new_core_and_keeps_everything_else(self):
        fixture = self.upgrade_fixture()
        deployment = fixture.deployment
        trace, backup = [], {"sha256": "c" * 64, "output": "/var/backups/sfss-inbound/upgrade.tar"}
        with ExitStack() as stack:
            patchers = self.upgrade_patches(fixture, trace, backup)
            handles = {name: stack.enter_context(patcher) for name, patcher in patchers.items()}
            result = deployment.upgrade_release(*self.candidate("REL-B", fixture.released))
        # 顺序：停机备份 → 重新渲染（先读数据库里的访问白名单）→ 重新封存 → 记审计 → 预检
        self.assertEqual(["export", "admin", "fingerprint", "admin", "preflight"], [item[0] for item in trace])
        self.assertEqual("backup", trace[0][1])                                            # 不给路径：默认位置，文件名带两个发布编号
        self.assertRegex(trace[0][2], r"/var/backups/sfss-inbound/upgrade-rel-2026\.11\.25-01-rel-2026\.12\.11-99-\d{8}T\d{6}Z\.tar")
        self.assertEqual("show-access-policy", trace[1][1])
        self.assertEqual(("admin", "record-release-change", "--data-dir", "/srv/sfss-inbound", "--action", "upgraded",
                          "--previous", fixture.first, "--release", fixture.second, "--backup-sha256", "c" * 64), trace[3])
        self.assertEqual([fixture.installed["CORE_IMAGE"], fixture.images["sfss-release/core:rel-b"]["Id"]],
                         [call.args[0] for call in handles["schema"].call_args_list])      # 比较的是新旧核心镜像
        core = fixture.images["sfss-release/core:rel-b"]["Id"]
        on_disk = json.loads((deployment.config / "images.lock.json").read_text())
        self.assertEqual((fixture.second, core, core), (on_disk["release_id"], on_disk["CORE_IMAGE"], on_disk["CORE_IMAGE_ID"]))
        self.assertEqual(fixture.installed["PYTHON_IMAGE"], on_disk["PYTHON_IMAGE"])            # 基础镜像原样保留
        compose = dict(line.split("=", 1) for line in (deployment.config / "compose.env").read_text().splitlines())
        self.assertEqual(core, compose["CORE_IMAGE"])
        self.assertIn(f"SFSS_RELEASE_ID={fixture.second}\n", self.answers.read_text())            # 应答文件只改这一行
        self.assertEqual(fixture.second, deployment.values["SFSS_RELEASE_ID"])
        self.assertIn(f"SFSS_RELEASE_ID={fixture.second}\n", (deployment.config / "core.env").read_text())
        self.assertEqual({"previous": fixture.first, "release": fixture.second, "backup": backup, "status": "ok"},
                         {key: result[key] for key in ("previous", "release", "backup", "status")})
        snapshot = Path(result["snapshot"])                                                  # 回退要恢复的就是这份快照
        self.assertTrue(deployment.state / "changes" in snapshot.parents)
        self.assertEqual(fixture.first, json.loads((snapshot / "config" / "images.lock.json").read_text())["release_id"])
        self.assertIn(f"SFSS_RELEASE_ID={fixture.first}\n", (snapshot / "answers.env").read_text())
        self.assertEqual(0o600, (snapshot / "answers.env").stat().st_mode & 0o777)

    def test_render_takes_the_recorded_access_policy_only_while_rendering(self):
        """渲染以数据库记录为准，但记录只用于渲染：渲染之后 self.values 与应答文件一致，lock() 据此核对 compose.env。"""
        deployment, lock, fake = self.access_policy_fixture()
        self.initialized(deployment)
        before = {key: deployment.values.get(key) for key in DEPLOY.Deployment.RECORDED_POLICY_KEYS}
        recorded = {"recorded": True, "management_source_cidrs": ["10.9.0.0/16"],
                    "green_portal_cidrs": ["10.11.14.0/24"], "landing_green_cidrs": [], "landing_red_cidrs": []}
        with patch.object(deployment, "admin", return_value=recorded), patch.object(DEPLOY, "run", side_effect=fake):
            deployment.render(lock)
        self.assertIn("    allow 10.11.14.0/24;", (deployment.config / "green.conf").read_text())      # 网关按记录渲染
        self.assertIn("SFSS_ADMIN_SOURCE_CIDRS=10.9.0.0/16\n", (deployment.config / "core.env").read_text())
        self.assertEqual(before, {key: deployment.values.get(key) for key in before})                  # 应答值原样
        self.assertTrue(deployment.compose_env_matches(lock), "compose.env is still the answers and the image lock")

    def test_an_in_place_upgrade_works_after_the_access_policy_was_changed_on_the_host(self):
        """改过白名单之后再原地升级（2026-12-21 在生产上失败的那一步）。

        set-access-policy 把新名单记进数据库，应答文件里仍是部署时的初始值。升级先用应答值写出 compose.env，渲染时
        再把数据库记录叠加到应答值上，随后 fingerprint() 里的 lock() 拿叠加后的值去核对 compose.env。此前渲染把记录
        留在了 self.values 里，于是“compose.env differs from the reviewed answers …”，升级被回退。
        """
        fixture = self.upgrade_fixture()
        deployment = fixture.deployment
        recorded = {"recorded": True, "management_source_cidrs": ["10.20.10.0/24", "10.9.0.0/16"],
                    "green_portal_cidrs": ["10.11.14.0/24"], "landing_green_cidrs": [], "landing_red_cidrs": []}
        calls, trace, backup = [], [], {"sha256": "c" * 64, "output": "/var/backups/sfss-inbound/upgrade.tar"}

        def admin(*args):
            calls.append(args[0])
            return recorded if args[0] == "show-access-policy" else {"status": "ok", "sha256": "d" * 64}

        def guarding(core=False):
            # 真实的 lock() 只差 Docker：核对 compose.env 的那一句原样执行。
            on_disk = json.loads(deployment.lock_path.read_text())
            if not deployment.compose_env_matches(on_disk):
                raise ValueError("compose.env differs from the reviewed answers and immutable image lock")
            return on_disk

        def seal():
            # 夹具里没有信任包，封存清单只记 core.env 的摘要（真实清单还覆盖其余配置文件与秘密）。
            (deployment.config / "deployment.lock.json").write_text(json.dumps({"core.env": DEPLOY.sha(deployment.config / "core.env")}))

        with ExitStack() as stack:
            patchers = self.upgrade_patches(fixture, trace, backup)
            del patchers["fingerprint"]                                   # 封存用真的：核对就发生在它里面
            patchers.update(lock=patch.object(deployment, "lock", side_effect=guarding), admin=patch.object(deployment, "admin", side_effect=admin),
                            offline=patch.object(deployment, "offline"), pending=patch.object(deployment, "apply_pending_scanner_policy"),
                            sealing=patch.object(deployment, "seal_configuration", side_effect=seal))
            for patcher in patchers.values(): stack.enter_context(patcher)
            result = deployment.upgrade_release(*self.candidate("REL-B", fixture.released))
        self.assertEqual(("ok", fixture.second), (result["status"], result["release"]))
        self.assertEqual(["show-access-policy", "config-fingerprint", "record-release-change"], calls)
        core_env = (deployment.config / "core.env").read_text()
        self.assertIn("SFSS_EXPECTED_CONFIG_SHA256=" + "d" * 64 + "\n", core_env)                # 真的封存了
        self.assertIn("SFSS_ADMIN_SOURCE_CIDRS=10.20.10.0/24,10.9.0.0/16\n", core_env)           # 管理来源按记录渲染
        self.assertEqual(DEPLOY.sha(deployment.config / "core.env"),
                         json.loads((deployment.config / "deployment.lock.json").read_text())["core.env"])
        self.assertIn("    allow 10.11.14.0/24;", (deployment.config / "green.conf").read_text())
        self.assertEqual({"GREEN_PORTAL_CIDRS": "", "SFSS_ADMIN_SOURCE_CIDRS": "10.20.10.0/24"},   # 应答值没有被记录改写
                         {key: deployment.values[key] for key in ("GREEN_PORTAL_CIDRS", "SFSS_ADMIN_SOURCE_CIDRS")})
        fresh = DEPLOY.Deployment(self.answers)                        # 下一个进程（stack.sh up）核对的是同一份 compose.env
        self.assertTrue(fresh.compose_env_matches(json.loads(fresh.lock_path.read_text())))

    def test_upgrade_release_refuses_anything_outside_its_envelope_before_touching_the_deployment(self):
        fixture = self.upgrade_fixture()
        deployment = fixture.deployment

        def refused(name, changes, reasons, schema=(15, 15), seal=None):
            if seal is not None: (deployment.config / "deployment.lock.json").write_text(json.dumps(seal))
            before, answers_before = self.upgrade_files(deployment), self.answers.read_text()
            trace, backup = [], {"sha256": "c" * 64, "output": "/var/backups/sfss-inbound/upgrade.tar"}
            with ExitStack() as stack:
                patchers = self.upgrade_patches(fixture, trace, backup, schema=schema)
                handles = {key: stack.enter_context(patcher) for key, patcher in patchers.items()}
                with self.assertRaisesRegex(ValueError, "cannot be installed in place") as error:
                    deployment.upgrade_release(*self.candidate(name, fixture.released, **changes))
                for reason in reasons: self.assertIn(reason, str(error.exception))
                handles["export"].assert_not_called()                 # 什么都没动：连备份都没做
                self.assertEqual(before, self.upgrade_files(deployment))
                self.assertEqual(answers_before, self.answers.read_text())
                return handles["schema"], str(error.exception)

        # 每一条原因都列出来，一次看完；新核心镜像没有加载时，谈不上数据库结构
        probe, message = refused(
            "many-reasons",
            dict(NGINX_IMAGE_FINGERPRINT="f" * 64, S3_IMAGE="sha256:" + "5" * 64, S3_IMAGE_FINGERPRINT="e" * 64,
                 source_sha256="0" * 64, CORE_IMAGE_REF="sfss-release/core:not-loaded"),
            ("NGINX_IMAGE differs", "S3_IMAGE is selected in only one", "run the new release's own kit",
             "compose.yaml differs", "image is not available locally"),
            seal={"compose.yaml": "0" * 64})
        probe.assert_not_called()
        self.assertNotIn("database schema", message)
        (deployment.config / "deployment.lock.json").write_text(json.dumps(fixture.seal))
        refused("same", dict(release_id=fixture.first), ("already the installed release",))
        refused("tampered", dict(CORE_IMAGE_FINGERPRINT="0" * 64), ("loaded image content differs",))
        refused("unnamed", dict(release_id="CHANGE-ME"), ("no valid release ID",))
        refused("migrating", dict(), ("database schema changes from version 15 to 16",), schema=(15, 16))
        # 读不出结构版本（例如镜像里的应用根本起不来）：与其它原因一起列出，异常不盖掉已经查到的原因
        refused("unreadable", dict(source_sha256="0" * 64),
                ("run the new release's own kit", "schema version of a core image could not be read", "does not start"),
                schema=ValueError("the application in the image does not start"))
        with patch.object(deployment, "lock", return_value=fixture.installed), patch.object(deployment, "offline"), \
             patch.object(deployment, "export") as exporter:
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):                 # 摘要不符：连内容都不读
                target, _ = self.candidate("REL-B", fixture.released)
                deployment.upgrade_release(target, "0" * 64)
            exporter.assert_not_called()
        self.assertEqual(fixture.first, deployment.values["SFSS_RELEASE_ID"])

    def test_image_schema_version_runs_an_expression_the_application_really_satisfies(self):
        """探测命令在真实源码上执行一遍：镜像里装的就是同一份源码。SCHEMA_VERSION 是 Store 的类属性——
        此前表达式按模块级名字导入，真实镜像上每次升级都在这一步失败，而这里的测试把整个探测替换掉了。"""
        from sfss.db import Store
        deployment = DEPLOY.Deployment(self.answers)
        image = "sha256:" + "1" * 64
        with patch.object(DEPLOY, "run", return_value=str(Store.SCHEMA_VERSION)) as run:   # run() 返回去掉首尾空白的输出
            self.assertEqual(Store.SCHEMA_VERSION, deployment.image_schema_version(image))
        command = run.call_args.args[0]
        self.assertEqual(("none", "10001:10001", image, DEPLOY.Deployment.SCHEMA_PROBE),
                         (command[command.index("--network") + 1], command[command.index("--user") + 1],
                          command[-3], command[-1]))
        self.assertIn("--read-only", command)
        result = subprocess.run([sys.executable, "-c", command[-1]], cwd=ROOT, capture_output=True, text=True,
                                env={**os.environ, "PYTHONPATH": str(ROOT / "src")})
        self.assertEqual((0, str(Store.SCHEMA_VERSION)), (result.returncode, result.stdout.strip()), result.stderr)
        with patch.object(DEPLOY, "run", side_effect=subprocess.CalledProcessError(1, "docker")):
            with self.assertRaisesRegex(ValueError, "does not start"):
                deployment.image_schema_version(image)
        with patch.object(DEPLOY, "run", return_value="Traceback (most recent call last)"):
            with self.assertRaisesRegex(ValueError, "does not report"):
                deployment.image_schema_version(image)

    def test_upgrade_release_restores_the_installed_release_when_a_later_step_fails(self):
        fixture = self.upgrade_fixture()
        deployment = fixture.deployment
        target = self.candidate("REL-B", fixture.released)
        before, answers_before = self.upgrade_files(deployment), self.answers.read_text()
        for step, behaviour in (("rendering", {"admin": subprocess.CalledProcessError(125, "docker compose run")}),
                                ("preflight", {"preflight": {"status": "degraded", "production_candidate": False,
                                                             "failed_checks": ["scanners"]}})):
            with self.subTest(step=step):
                trace, backup = [], {"sha256": "c" * 64, "output": "/var/backups/sfss-inbound/upgrade.tar"}
                with ExitStack() as stack:
                    for patcher in self.upgrade_patches(fixture, trace, backup, **behaviour).values():
                        stack.enter_context(patcher)
                    with self.assertRaisesRegex(ValueError, "release upgrade failed and was rolled back "
                                                            "\\(the previous release is installed again\\)"):
                        deployment.upgrade_release(*target, "/var/backups/chosen.tar")     # 指定的备份路径原样使用
                self.assertEqual(("export", "backup", "/var/backups/chosen.tar"), trace[0])
                # 不留下“镜像锁是新值、其余是旧值”的半成品：配置目录与应答文件都回到升级前
                self.assertEqual(before, self.upgrade_files(deployment))
                self.assertEqual(answers_before, self.answers.read_text())
                self.assertEqual(fixture.first, deployment.values["SFSS_RELEASE_ID"])

    def test_rollback_release_puts_the_previous_release_back_and_records_it(self):
        fixture = self.upgrade_fixture()
        deployment = fixture.deployment
        trace, backup = [], {"sha256": "c" * 64, "output": "/var/backups/sfss-inbound/upgrade.tar"}
        with ExitStack() as stack:
            for patcher in self.upgrade_patches(fixture, trace, backup).values():
                stack.enter_context(patcher)
            result = deployment.upgrade_release(*self.candidate("REL-B", fixture.released))
        self.assertEqual(fixture.second, json.loads((deployment.config / "images.lock.json").read_text())["release_id"])
        calls = []

        def admin(*args):
            calls.append(args)
            return {"status": "ok"}

        with patch.object(deployment, "lock", return_value=fixture.installed), patch.object(deployment, "offline"), \
             patch.object(DEPLOY, "run", side_effect=lambda args, **kwargs: calls.append(tuple(args[-2:])) or ""), \
             patch.object(deployment, "admin", side_effect=admin):
            rolled = deployment.rollback_release(result["snapshot"])
        self.assertEqual(("stop", "core"), calls[0])                              # 先停掉没有通过验证的新核心
        self.assertEqual(("record-release-change", "--data-dir", "/srv/sfss-inbound", "--action", "rolled_back",
                          "--previous", fixture.second, "--release", fixture.first), calls[1])
        self.assertEqual(("rolled back", fixture.second, fixture.first, []),
                         (rolled["status"], rolled["previous"], rolled["release"], rolled["problems"]))
        on_disk = json.loads((deployment.config / "images.lock.json").read_text())
        self.assertEqual((fixture.first, fixture.installed["CORE_IMAGE"]), (on_disk["release_id"], on_disk["CORE_IMAGE"]))
        self.assertIn(f"SFSS_RELEASE_ID={fixture.first}\n", self.answers.read_text())
        self.assertEqual(fixture.first, deployment.values["SFSS_RELEASE_ID"])
        self.assertIn(f"SFSS_RELEASE_ID={fixture.first}\n", (deployment.config / "core.env").read_text())
        # 审计写不进去也不耽误恢复：如实报告
        with patch.object(deployment, "lock", return_value=fixture.installed), patch.object(deployment, "offline"), \
             patch.object(DEPLOY, "run", return_value=""), \
             patch.object(deployment, "admin", side_effect=ValueError("sfss-admin failed")):
            rolled = deployment.rollback_release(result["snapshot"])
        self.assertEqual(["the rollback is not in the audit log: sfss-admin failed"], rolled["problems"])
        self.assertEqual(fixture.first, json.loads((deployment.config / "images.lock.json").read_text())["release_id"])
        with patch.object(deployment, "admin") as admin:
            with self.assertRaisesRegex(ValueError, "needs the snapshot directory"):
                deployment.rollback_release(self.root)
            admin.assert_not_called()

    def test_release_upgrade_cli(self):
        self.upgrade_fixture()
        with patch.object(DEPLOY.Deployment, "upgrade_release", return_value={"status": "ok"}) as upgrade, \
             patch.object(DEPLOY.Deployment, "rollback_release", return_value={"status": "rolled back"}) as rollback, \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            prefix = ["--env", str(self.answers)]
            self.assertEqual(0, DEPLOY.main(prefix + ["upgrade-release", "--image-lock", "/root/b.json", "--expected-sha256", "d" * 64]))
            upgrade.assert_called_once_with("/root/b.json", "d" * 64, None)
            self.assertEqual("ok", json.loads(out.getvalue().strip().splitlines()[-1])["status"])
            out.seek(0); out.truncate()
            self.assertEqual(0, DEPLOY.main(prefix + ["upgrade-release", "--image-lock", "/root/b.json", "--expected-sha256", "d" * 64,
                                                      "--backup-output", "/var/backups/chosen.tar"]))
            upgrade.assert_called_with("/root/b.json", "d" * 64, "/var/backups/chosen.tar")
            out.seek(0); out.truncate()
            self.assertEqual(0, DEPLOY.main(prefix + ["rollback-release", "--snapshot", "/state/changes/upgrade-1"]))
            rollback.assert_called_once_with("/state/changes/upgrade-1")
            for arguments, detail in ((["upgrade-release", "--image-lock", "/root/b.json"], "requires --image-lock and --expected-sha256"),
                                      (["rollback-release"], "requires --snapshot"),
                                      (["fingerprint", "--snapshot", "/state/changes/upgrade-1"], "available only with rollback-release"),
                                      (["fingerprint", "--backup-output", "/var/backups/x.tar"], "available only with upgrade-release")):
                out.seek(0); out.truncate()
                self.assertEqual(1, DEPLOY.main(prefix + arguments))
                reply = json.loads(out.getvalue().strip().splitlines()[-1])
                self.assertEqual("error", reply["status"])
                self.assertIn(detail, reply["detail"])

    def test_zone_portals_carry_the_approver_to_do_and_decisions(self):
        """平台内审批的审批人是域用户，在绿区、红区门户处理待办：带外发的区域网关模板（独立部署包的
        *-outbound.conf、*-bidirectional.conf 与合并部署的 red.conf / green.conf）都放行待办列表（只读）与审批决定（只写）。
        谁能决定由核心判定（申请人、非当前级别审批人一律 403；旧的本地审批仍只接受管理面），
        网关这一层只限定方法与路径；管理接口不经区域门户，纯入站部署包的模板没有外发、不放行这两个路径。"""
        nginx = ROOT / "deploy" / "nginx"
        for name in ("red-outbound.conf", "green-outbound.conf", "red-bidirectional.conf", "green-bidirectional.conf",
                     "red.conf", "green.conf"):
            template = (nginx / name).read_text(encoding="utf-8")
            with self.subTest(gateway=name):
                self.assertIn("location ~ ^/v1/approvals/pending$ { limit_except GET { deny all; }", template)
                self.assertIn("location ~ ^/v1/outbound/[^/]+/decision$ { limit_except POST { deny all; }", template)
                self.assertNotIn("^/v1/admin/", template)
        for name in ("red-inbound.conf", "green-inbound.conf"):
            template = (nginx / name).read_text(encoding="utf-8")
            with self.subTest(gateway=name):
                self.assertNotIn("/v1/approvals/", template)
                self.assertNotIn("/decision$", template)

    def test_bidirectional_gateway_templates_are_exactly_the_union_of_both_directions(self):
        """双向模板是入站与出站两套模板的并集（比较 location 行，方向字样归一后）：任一方向以后新增、删除或改动
        一条路由而没有同步双向模板，这里就失败。蓝区模板只差上游套接字（双向不带方向后缀）；代理片段只差蓝区主机名。"""
        nginx = ROOT / "deploy" / "nginx"
        short = {"inbound": "in", "outbound": "out", "bidirectional": "bi"}
        def lines(name, mode):
            content = (nginx / name).read_text(encoding="utf-8").replace(f"sfss-{short[mode]}-", "sfss-X-")
            content = content.replace(f"blue-{short[mode]}-sfss.internal", "blue-X-sfss.internal")
            # 三个门户共有的列表接口在各方向列出的资源不同：/v1/me 加上本方向读的那一种
            return {re.sub(r"\^/v1/\(me\|[^)]+\)", "^/v1/(me|LIST)", line.strip())
                    for line in content.splitlines() if line.strip().startswith("location ")}
        for role in ("green", "red", "admin"):
            inbound, outbound, both = (lines(f"{role}-{mode}.conf", mode) for mode in ("inbound", "outbound", "bidirectional"))
            self.assertTrue(inbound and outbound, role)                                   # 两边都确实读到了路由
            self.assertEqual(inbound | outbound, both, role)
            self.assertEqual(lines(f"{role}-inbound.conf", "inbound") - lines(f"{role}-outbound.conf", "outbound"),
                             both - lines(f"{role}-outbound.conf", "outbound"), role)       # 双向没有多出任何一方向没有的路由
        def blue(mode):
            content = (nginx / f"blue-core-{mode}.conf").read_text(encoding="utf-8")
            content = content.replace(f"blue-{short[mode]}-sfss.internal", "blue-X").replace(f"sfss_{mode}_core", "sfss_X_core")
            return {line.strip().replace(f"/run/sfss-{mode}/", "/run/sfss-X/").replace("/run/sfss/", "/run/sfss-X/")
                    for line in content.splitlines() if line.strip()}
        self.assertEqual(blue("inbound"), blue("bidirectional"))
        self.assertEqual(blue("outbound"), blue("bidirectional"))
        for role in ("green", "red", "admin"):
            include = lambda mode: (nginx / f"sfss-{short[mode]}-{role}-proxy.inc").read_text(encoding="utf-8").replace(
                f"blue-{short[mode]}-sfss.internal", "blue-X")
            self.assertEqual(include("inbound"), include("bidirectional"), role)
            self.assertEqual(set(include("outbound").splitlines()), set(include("bidirectional").splitlines()), role)

    def test_smtp_password_is_stored_by_a_one_off_container_and_left_out_of_the_seal(self):
        """审批邮件的 SMTP 口令只经标准输入进入一次性容器（服务账号、只读根文件系统、无网络、无额外能力），
        由容器原子写入私有目录；命令行、结果里都没有口令。这个文件不计入配置封存：换口令不必重新封存，
        封存记录里也不留一个可被离线猜解的口令哈希——属主、类型与权限的检查照样适用。"""
        (self.root / "secrets").mkdir()
        deployment = DEPLOY.Deployment(self.answers)
        deployment.state.mkdir(parents=True, exist_ok=True)
        image = "python@sha256:" + "a" * 64
        deployment.lock_path.parent.mkdir(parents=True, exist_ok=True)
        deployment.lock_path.write_text(json.dumps({"PYTHON_IMAGE": image}))
        stdin = SimpleNamespace(buffer=io.BytesIO(b"mail-secret\r\n"))
        with patch.object(DEPLOY.sys, "stdin", stdin), patch.object(deployment, "lock"), \
             patch.object(deployment, "smtp_endpoint", return_value="smtp.example.internal:587"), \
             patch.object(DEPLOY, "docker_environment", return_value={}), \
             patch.object(DEPLOY.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"ok\n")) as run:
            result = deployment.smtp_password()
        command = run.call_args.args[0]
        for item in ("run", "--rm", "-i", "--network", "none", "--read-only", "--user", "10001:10001", "--cap-drop", "ALL",
                     "--security-opt", "no-new-privileges:true", image, "python", "-c"):
            self.assertIn(item, command)
        self.assertEqual(f"type=bind,src={deployment.secrets},dst=/secrets", command[command.index("--mount") + 1])
        self.assertEqual(b"mail-secret\n", run.call_args.kwargs["input"])                 # 行尾的 CR 去掉，口令只走标准输入
        self.assertTrue(run.call_args.kwargs["check"])
        self.assertNotIn("mail-secret", " ".join(str(part) for part in command))
        self.assertEqual({"status": "ok", "operation": "smtp-password", "file": "secrets/smtp-password", "stored": True,
                          "endpoint": "smtp.example.internal:587"}, result)
        # 口令只为管理台当前配置的那一台邮件服务器设置：服务器地址作为脚本参数进容器，写在口令文件的第一行
        self.assertEqual("smtp.example.internal:587", command[-1])
        script = command[command.index("-c") + 1]
        compile(script, "<smtp password helper>", "exec")
        self.assertIn('("smtp-endpoint: "+sys.argv[1]+"\\n").encode("utf-8")+secret+b"\\n"', script)
        for piece in ('info.st_uid!=10001', "os.fchmod(handle,0o400)", 'os.replace(temporary,folder/"smtp-password")',
                      "except BaseException:", "any(byte<33 or byte>126 for byte in secret)"):
            self.assertIn(piece, script)
        for rejected, reason in ((b"\n", "printable"), (b"a" * 257 + b"\n", "printable"), (b"two words\x00\n", "printable"),
                                 (b"has a space\n", "without spaces"), (b"trailing \n", "without spaces"), (b"\x1b[31m\n", "without spaces")):
            with patch.object(DEPLOY.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(rejected))), \
                 patch.object(DEPLOY.subprocess, "run") as run:
                with self.assertRaisesRegex(ValueError, reason):
                    deployment.smtp_password()
                run.assert_not_called()
        source = (ROOT / "deploy/docker-production-inbound/manage.py").read_text(encoding="utf-8")
        inventory = source[source.index("for path in sorted(Path('/secrets').iterdir()):"):source.index("if path.name=='smtp-password': continue")]
        self.assertIn("raise SystemExit('secret file ownership, type or mode drifted')", inventory)   # 属主与权限检查先于豁免
        self.assertIn('"revoke-local-password", "smtp-password", "initialize"', source)
        self.assertIn('elif args.command == "smtp-password":\n                result = deployment.smtp_password()', source)
        self.assertNotIn("smtp-password", (ROOT / "deploy/docker-production-inbound/compose.yaml").read_text(encoding="utf-8"))
        self.assertNotIn("SMTP_PASSWORD", (ROOT / "deploy/docker-production-inbound/answers.production.env.example").read_text(encoding="utf-8"))

    def test_zone_gateways_run_nginx_and_a_heartbeat_loop(self):
        """区域健康状态的数据来源：三个区域网关的入口脚本是 nginx + 每 30 秒一次的心跳，间隔与核心常量一致；
        网关模板里的心跳路径只允许容器内部访问，并经蓝区转给核心的 /v1/gateway/heartbeat。"""
        from sfss.service import SFSSService
        kit = ROOT / "deploy/docker-production-inbound"
        script = (kit / "gateway-entrypoint.sh").read_text(encoding="utf-8")
        self.assertEqual(SFSSService.GATEWAY_HEARTBEAT_SECONDS, int(re.search(r"^HEARTBEAT_SECONDS=(\d+)$", script, flags=re.M).group(1)))
        self.assertIn('nginx -g \'daemon off;\' &', script)                          # nginx 仍是等待的对象
        self.assertIn('wait "$NGINX_PID"', script)
        self.assertIn('kill -TERM "$NGINX_PID"', script)                             # 停止信号转给 nginx，在途传输照常收尾
        self.assertIn("https://127.0.0.1:8443/__heartbeat", script)
        for role in ("green", "red", "admin"):
            template = (ROOT / "deploy" / "nginx" / f"{role}-inbound.conf").read_text(encoding="utf-8")
            location = re.search(r"location = /__heartbeat \{(.*?)\n    \}", template, flags=re.S)
            self.assertIsNotNone(location, role)
            self.assertIn("allow 127.0.0.1; deny all;", location.group(1))             # 外部访问不到心跳路径
            self.assertIn("rewrite ^ /v1/gateway/heartbeat break;", location.group(1))
            self.assertIn(f"include /etc/nginx/sfss-in-{role}-proxy.inc;", location.group(1))   # 以本网关的 mTLS 身份转发
        compose = (kit / "compose.yaml").read_text(encoding="utf-8")
        for role in ("green", "red", "admin"):
            block = re.search(rf"(?ms)^  {role}:\n(.*?)(?=^  [a-z][a-z-]*:\n|\Z)", compose).group(0)
            self.assertIn("entrypoint: [/bin/sh, /opt/sfss/gateway-entrypoint.sh]", block, role)
            self.assertIn("command: []", block, role)
            self.assertIn("config/gateway-entrypoint.sh:/opt/sfss/gateway-entrypoint.sh:ro", block, role)
        self.assertNotIn("gateway-entrypoint", compose[:compose.index("\n  green:\n")])   # 蓝区入口不带心跳

    def test_compose_file_keeps_interpolation_out_of_bare_flow_scalars(self):
        """compose.yaml 是静态文件，变量只能写在块上下文的裸标量或引号里。YAML 的行内序列 [ ... ] 里裸标量不能含 {，
        `aliases: [${VAR:-x}]` 会让 docker compose 解析失败。单元测试用假数据比对挂载，不用真解析器读这个文件，
        所以这个错误直到 Docker 冒烟的 initialize 才暴露：这里用一条不依赖第三方的静态检查守住，装了 PyYAML 时再真解析一遍。"""
        compose = (ROOT / "deploy/docker-production-inbound/compose.yaml").read_text(encoding="utf-8")
        for number, line in enumerate(compose.splitlines(), 1):
            for flow in re.findall(r"\[([^\[\]]*)\]", line):
                bare = re.sub(r'"(?:[^"\\]|\\.)*"', '""', flow)          # 去掉双引号字符串，剩下的是裸标量
                self.assertNotIn("${", bare, f"compose.yaml line {number}: quote the interpolated value inside [ ... ]")
        try:
            import yaml                                                   # 可选：装了 PyYAML 就真的解析一遍
        except ImportError:
            return
        loaded = yaml.safe_load(compose)
        self.assertEqual(["${BLUE_COMMON_NAME:-blue-in-sfss.internal}"], loaded["services"]["blue"]["networks"]["gateway"]["aliases"])

    def test_compose_variables_default_to_the_inbound_profile(self):
        """compose.yaml 里每个 ${变量:-缺省值} 的缺省值必须就是入站 profile 的值（已有的入站部署不设这些变量），
        出站部署由 compose.env 覆盖。这个文件曾被写错两处，单元测试都用假数据比对挂载、不用真解析器，所以都没拦住，
        直到 Docker 冒烟才暴露：行内序列里的变量没加引号（YAML 解析失败）、套接字目录的缺省值写成了数据目录
        （入站部署里数据目录会被套接字目录盖住）。这里逐条钉死。"""
        profile = DEPLOY.direction_profile("inbound")
        compose = (ROOT / "deploy/docker-production-inbound/compose.yaml").read_text(encoding="utf-8")
        # 变量名 → 它在 compose.yaml 里的值（入站 profile）、出现的次数
        for variable, value, count in (("CONTAINER_DATA_DIR", profile["data_dir"], 1), ("CONTAINER_RUN_DIR", profile["run_dir"], 3),
                                       ("CONTAINER_SECRETS_DIR", profile["secrets_dir"], 4),
                                       ("BLUE_COMMON_NAME", profile["blue_common_name"], 1),
                                       ("PROXY_INC_PREFIX", profile["proxy_prefix"], 6)):
            self.assertEqual(count, compose.count("${" + variable + ":-"), variable)               # 每次出现都带缺省值
            self.assertEqual(count, compose.count("${%s:-%s}" % (variable, value)), variable)     # 缺省值就是入站的值
            self.assertEqual(0, compose.count("${%s}" % variable), variable)                      # 不带缺省值：入站部署会缺这个变量
        self.assertEqual(1, compose.count('${CONTAINER_RUN_DIR:-%s}/core.sock' % profile["run_dir"]))
        self.assertEqual(1, compose.count('"${BLUE_COMMON_NAME:-%s}"' % profile["blue_common_name"]))     # 行内序列里必须加引号

    def reviewed_compose(self, deployment, lock):
        """一份恰好符合评审基线的 compose config 输出。"""
        state, secrets, config = deployment.state, deployment.secrets, deployment.config
        def volumes(items):
            return [{"type": "bind", "source": str(source), "target": target, "read_only": readonly}
                    for source, target, readonly in items]
        def service(image, mounts, networks, **extra):
            return {"image": image, "user": "10001:10001", "read_only": True, "cap_drop": ["ALL"],
                    "security_opt": ["no-new-privileges:true"], "mem_limit": 268435456, "pids_limit": 256,
                    "cpus": 1.0, "volumes": volumes(mounts), "networks": networks, "ports": [], **extra}
        nginx = {"entrypoint": ["nginx"], "command": ["-g", "daemon off;"]}
        return {"services": {
            "core": service(lock["CORE_IMAGE"], [
                (state / "data", "/srv/sfss-inbound", False), (state / "socket", "/run/sfss-inbound", False),
                (state / "updater-socket", "/run/sfss-updater", True), (config / "clamd.conf", "/etc/sfss/clamd.conf", True),
                (secrets, "/run/credentials/sfss-inbound", True), (config / "production.yar", "/etc/sfss/rules/production.yar", True),
                (config / "core-ca-bundle.pem", "/etc/sfss/core-ca-bundle.pem", True)],
                {"scanner": {}, "identity": {}, "s3": {}}),
            "blue": service(lock["NGINX_IMAGE"], [(config / "blue.conf", "/etc/nginx/nginx.conf", True),
                                                   (state / "tls/blue", "/etc/sfss/tls", True),
                                                   (state / "socket", "/run/sfss-inbound", True)], {"gateway": {}}, **nginx),
            # 区域网关 = nginx + 心跳循环：入口是 gateway-entrypoint.sh，没有 command；蓝区入口与统一入口仍是纯 nginx。
            **{role: service(lock["NGINX_IMAGE"], [(config / f"{role}.conf", "/etc/nginx/nginx.conf", True),
                                                   (config / f"sfss-in-{role}-proxy.inc", f"/etc/nginx/sfss-in-{role}-proxy.inc", True),
                                                   (config / "gateway-entrypoint.sh", "/opt/sfss/gateway-entrypoint.sh", True),
                                                   (state / "tls" / role, "/etc/sfss/tls", True)], {"gateway": {}},
                              ports=[{"protocol": "tcp", "host_ip": "127.0.0.1", "target": 8443, "published": str(8443 + n)}],
                              **{**nginx, "entrypoint": ["/bin/sh", "/opt/sfss/gateway-entrypoint.sh"], "command": None})
               for n, role in enumerate(("green", "red", "admin"))},
            "landing": service(lock["NGINX_IMAGE"], [(config / "landing.conf", "/etc/nginx/nginx.conf", True),
                                                     (state / "tls/landing", "/etc/sfss/tls", True)], {"landing": {}}, **nginx),
            "updater": service(lock["UPDATER_IMAGE"], [(config / "updater-freshclam.conf", "/etc/sfss/freshclam.conf", True),
                                                       (state / "clamdb", "/var/lib/clamav", False),
                                                       (state / "updater-socket", "/run/sfss-updater", False)], {"updates": {}},
                               entrypoint=["python3", "/opt/updater.py"], command=None),
            "clamav": service(lock["CLAMAV_IMAGE"], [(config / "clamd.conf", "/etc/clamav/clamd.conf", True),
                                                     (state / "clamdb", "/var/lib/clamav", True),
                                                     (state / "scanner-tmp", "/tmp", False)], {"scanner": {}},
                              entrypoint=["clamd"], command=None)},
            "networks": {"scanner": {"internal": True}}}

    def test_build_seals_core_and_updater_images_only(self):
        self.sso_answers()
        deployment, lock = self.locked_deployment()
        lock["python"] = "3.12.12"
        deployment.save_lock(lock)
        built = {"sfss-inbound-production:rel-2026.11.25-01": "sha256:" + "e" * 64,
                 "sfss-inbound-updater:rel-2026.11.25-01": "sha256:" + "f" * 64}
        builds = []
        def fake(args, **kwargs):
            if args[:2] == ["docker", "build"]:
                builds.append(args)
                tag = args[args.index("-t") + 1]
                if "--iidfile" in args:
                    Path(args[args.index("--iidfile") + 1]).write_text(built[tag])
                return None
            if args[:3] == ["docker", "image", "inspect"]:
                return built[args[3]]
            self.fail(f"unexpected operation: {args}")
        with patch.object(deployment, "lock", return_value=lock), patch.object(DEPLOY, "run", side_effect=fake):
            result = deployment.build()
        saved = json.loads(deployment.lock_path.read_text())
        self.assertEqual(set(built.values()), {saved["CORE_IMAGE"], saved["UPDATER_IMAGE"]})
        self.assertEqual(set(built.values()), {result["image"], result["updater_image"]})
        self.assertEqual(["Dockerfile.core", "Dockerfile.updater"], [Path(call[call.index("-f") + 1]).name for call in builds])
        self.assertFalse([name for name in saved if "KEYCLOAK" in name or "SSO" in name])

    def test_lock_enforces_core_trust_mount_and_exact_service_inventory(self):
        self.sso_answers()
        deployment, lock = self.locked_deployment()
        lock.update(CORE_IMAGE="sha256:" + "e" * 64, CORE_IMAGE_ID="sha256:" + "e" * 64,
                    UPDATER_IMAGE="sha256:" + "f" * 64, UPDATER_IMAGE_ID="sha256:" + "f" * 64)
        deployment.save_lock(lock)
        ids = {lock[name]: lock[name + "_ID"] for name in ("PYTHON_IMAGE", "NGINX_IMAGE", "CLAMAV_IMAGE", "CORE_IMAGE", "UPDATER_IMAGE")}
        def approve(effective):
            with patch.object(deployment, "compose", return_value=json.dumps(effective)), \
                 patch.object(DEPLOY, "run", side_effect=lambda args, **kw: ids[args[3]]):
                return deployment.lock(core=True)
        self.assertEqual(lock, approve(self.reviewed_compose(deployment, lock)))
        effective = self.reviewed_compose(deployment, lock)
        effective["services"]["core"]["volumes"] = [v for v in effective["services"]["core"]["volumes"] if "core-ca-bundle" not in v["source"]]
        with self.assertRaisesRegex(ValueError, "per-component mounts differ"):
            approve(effective)
        # 不得出现评审清单之外的服务（例如把身份服务重新塞回本部署）
        effective = self.reviewed_compose(deployment, lock)
        effective["services"]["keycloak"] = dict(effective["services"]["landing"])
        with self.assertRaisesRegex(ValueError, "service inventory differs"):
            approve(effective)
        effective = self.reviewed_compose(deployment, lock)
        effective["services"]["core"]["read_only"] = False
        with self.assertRaisesRegex(ValueError, "sandbox differs"):
            approve(effective)

    def test_env_never_interprets_shell_expansion_or_duplicate_keys(self):
        sentinel = self.root / "must-not-exist"
        for contents in (f"X=$(touch {sentinel})\n", f"X=`touch {sentinel}`\n", "X=one\nX=two\n", "export X=one\n"):
            with self.subTest(contents=contents):
                self.answers.write_text(contents)
                with self.assertRaises(ValueError): DEPLOY.parse_env(self.answers)
                self.assertFalse(sentinel.exists())

    def test_literal_quotes_and_dn_are_preserved(self):
        self.answers.write_text("#comment\nX='literal space'\nSFSS_SSO_ISSUER_URL=https://sso.example.internal/realms/sfss\nEMPTY=\n")
        self.assertEqual(DEPLOY.parse_env(self.answers), {"X":"literal space", "SFSS_SSO_ISSUER_URL":"https://sso.example.internal/realms/sfss", "EMPTY":""})

    def test_secret_tree_cannot_overlap_state_or_source(self):
        for value in (str(self.root / "state" / "secrets"), str(ROOT / "runtime-secrets")):
            self.values["HOST_SECRETS_DIR"] = value
            self.write_answers()
            with self.assertRaises(ValueError): DEPLOY.Deployment(self.answers)

    def test_runtime_paths_cannot_use_symlinks(self):
        real = self.root / "real"
        real.mkdir()
        alias = self.root / "alias"
        alias.symlink_to(real)
        self.values["HOST_STATE_DIR"] = str(alias / "state")
        self.write_answers()
        with self.assertRaises(ValueError): DEPLOY.Deployment(self.answers)

    def test_ports_cannot_collide(self):
        self.values.update(GREEN_PORT="8443", RED_PORT="8443")
        self.write_answers()
        with self.assertRaises(ValueError): DEPLOY.Deployment(self.answers)

    def test_ambient_compose_values_are_removed(self):
        with patch.dict(os.environ, {"CORE_IMAGE":"evil:latest", "HOST_STATE_DIR":"/other", "COMPOSE_FILE":"/evil.yml",
                                     "SFSS_ENVIRONMENT":"test", "DOCKER_CONTEXT":"authorized", "PATH":"/bin"}):
            environment = DEPLOY.docker_environment()
        self.assertEqual(environment["DOCKER_CONTEXT"], "authorized")
        self.assertEqual(environment["PATH"], "/bin")
        for name in ("CORE_IMAGE", "HOST_STATE_DIR", "COMPOSE_FILE", "SFSS_ENVIRONMENT"):
            self.assertNotIn(name, environment)

    def locked_deployment(self):
        deployment = DEPLOY.Deployment(self.answers)
        lock = {"format":1}
        for name, letter in (("PYTHON_IMAGE", "a"), ("NGINX_IMAGE", "b"), ("CLAMAV_IMAGE", "c")):
            lock[name] = f"reviewed/{name.lower()}@sha256:" + letter * 64
            lock[name + "_ID"] = "sha256:" + letter * 64
        deployment.save_lock(lock)
        return deployment, lock

    def test_lock_rejects_floating_images_before_docker_runs(self):
        deployment, lock = self.locked_deployment()
        lock["NGINX_IMAGE"] = "nginx:latest"
        deployment.save_lock(lock)
        with patch.object(DEPLOY, "run", return_value=lock["PYTHON_IMAGE_ID"]):
            with self.assertRaisesRegex(ValueError, "unlocked image"):
                deployment.lock()

    def test_offline_lock_uses_cached_registry_digests_without_pull(self):
        deployment = DEPLOY.Deployment(self.answers)
        calls = []
        def cached(args, **kwargs):
            calls.append(args)
            if args[:3] == ["docker", "image", "inspect"]:
                source = args[3]
                return json.dumps([{"Id":"sha256:" + "a" * 64,
                                    "RepoDigests":[source.rsplit(":", 1)[0] + "@sha256:" + "b" * 64]}])
            if args[:3] == ["docker", "run", "--rm"]:
                return "3.12.12"
            self.fail(f"unexpected network/build operation: {args}")
        with patch.object(DEPLOY, "run", side_effect=cached):
            result = deployment.lock_images(offline=True)
        self.assertEqual(result["status"], "ok")
        self.assertTrue(all(DEPLOY.PIN.fullmatch(result["images"][name])
                            for name in ("PYTHON_IMAGE", "NGINX_IMAGE", "CLAMAV_IMAGE")))
        self.assertFalse(any(args[:2] == ["docker", "pull"] for args in calls))

    def test_offline_lock_rejects_cache_without_registry_digest(self):
        deployment = DEPLOY.Deployment(self.answers)
        with patch.object(DEPLOY, "run", return_value=json.dumps([{"Id":"sha256:" + "a" * 64,
                                                                  "RepoDigests":[]}])):
            with self.assertRaisesRegex(ValueError, "registry digest unavailable"):
                deployment.lock_images(offline=True)
        self.assertFalse(deployment.lock_path.exists())

    def test_lock_rejects_local_image_identity_drift(self):
        deployment, lock = self.locked_deployment()
        with patch.object(DEPLOY, "run", return_value="sha256:" + "f" * 64):
            with self.assertRaisesRegex(ValueError, "identity changed"):
                deployment.lock()

    def test_lock_rejects_compose_env_tampering(self):
        deployment, lock = self.locked_deployment()
        deployment.compose_env.write_text(deployment.compose_env.read_text().replace(lock["NGINX_IMAGE"], "unreviewed:latest"))
        image_ids = [lock[name + "_ID"] for name in ("PYTHON_IMAGE", "NGINX_IMAGE", "CLAMAV_IMAGE")]
        with patch.object(DEPLOY, "run", side_effect=image_ids):
            with self.assertRaisesRegex(ValueError, "compose.env differs"):
                deployment.lock()

    def test_nginx_validation_does_not_reuse_running_static_address(self):
        deployment=DEPLOY.Deployment(self.answers)
        with patch.object(DEPLOY,"run") as run:
            deployment.check_nginx("blue",{"NGINX_IMAGE":"nginx@sha256:"+"a"*64})
        args=run.call_args.args[0]
        self.assertEqual("none",args[args.index("--network")+1])
        self.assertIn("--read-only",args)
        self.assertNotIn("--publish",args)
        self.assertNotIn("--ip",args)

    def test_pending_scanner_limit_stops_scanner_before_rewriting_config(self):
        deployment = DEPLOY.Deployment(self.answers)
        deployment.config.mkdir(parents=True)
        config=deployment.config/"clamd.conf";config.write_text("MaxFiles 10000\nAlertExceedsMax yes\n")
        def compose(*args,**kwargs):
            if args[0]=="run":return json.dumps({"max_files":50000})
            self.assertEqual(("stop","clamav"),args)
            self.assertIn("MaxFiles 10000",config.read_text())
        with patch.object(deployment,"compose",side_effect=compose):deployment.apply_pending_scanner_policy()
        self.assertEqual("MaxFiles 50000\nAlertExceedsMax yes\n",config.read_text())
        with patch.object(deployment,"compose",return_value=json.dumps({"max_files":0})):
            with self.assertRaises(ValueError):deployment.apply_pending_scanner_policy()
        self.assertIn("MaxFiles 50000",config.read_text())

    def test_preflight_waits_for_scanner_and_stops_it_on_failure(self):
        deployment, unused = self.locked_deployment()
        calls = []
        def compose(*args, **kwargs):
            calls.append(args)
            if args[0] == "up": raise RuntimeError("scanner startup failed")
        with patch.object(deployment, "lock"), patch.object(deployment, "offline"), patch.object(deployment, "validate_configuration_seal"), patch.object(deployment, "check_nginx"), patch.object(deployment, "compose", side_effect=compose):
            with self.assertRaisesRegex(RuntimeError, "scanner startup"):
                deployment.preflight()
        self.assertIn(("up", "-d", "--force-recreate", "--pull", "never", "--wait", "--wait-timeout", "360", "clamav"), calls)
        self.assertEqual(calls[-1], ("stop", "clamav"))

    def test_preflight_starts_object_storage_when_s3_is_locked(self):
        deployment, lock = self.locked_deployment()
        lock["S3_IMAGE"] = "reviewed/s3@sha256:" + "d" * 64
        lock["S3_IMAGE_ID"] = "sha256:" + "d" * 64
        deployment.save_lock(lock)
        calls = []
        with patch.object(deployment, "lock", return_value=lock), patch.object(deployment, "offline"), \
                patch.object(deployment, "validate_configuration_seal"), patch.object(deployment, "check_nginx"), \
                patch.object(deployment, "compose", side_effect=lambda *args, **kwargs: calls.append(args)), \
                patch.object(deployment, "admin", return_value={"status": "ok"}):
            self.assertEqual(deployment.preflight(), {"status": "ok"})
        self.assertIn(("up", "-d", "--pull", "never", "--no-build", "--wait", "--wait-timeout", "180", "minio"), calls)
        self.assertEqual(calls[-1], ("stop", "clamav"))

    def test_offline_refuses_restarting_or_paused_core(self):
        deployment, unused = self.locked_deployment()
        for state in ("running", "restarting", "paused", "removing"):
            with self.subTest(state=state), patch.object(deployment, "compose", return_value=json.dumps({"State":state})):
                with self.assertRaisesRegex(ValueError, "stop the core"):
                    deployment.offline()

    def test_apply_clamav_recreates_core_after_approved_preflight(self):
        deployment, unused = self.locked_deployment()
        events = []
        with patch.object(deployment, "lock"), patch.object(deployment, "fingerprint", side_effect=lambda: events.append("fingerprint") or {"sha256":"accepted"}), patch.object(deployment, "preflight", side_effect=lambda: events.append("preflight") or {"status":"ok", "production_candidate":True}), patch.object(DEPLOY, "run", side_effect=lambda args, **kw: events.append(args)):
            result = deployment.operate("apply-clamav")
        self.assertEqual(events[0][-2:], ["stop", "core"])
        self.assertEqual(events[1:3], ["fingerprint", "preflight"])
        starts = events[3:]
        self.assertEqual(starts[0][-2:], ["clamav", "updater"])
        self.assertEqual(starts[1][-1], "core")
        self.assertIn("--force-recreate", starts[1])
        self.assertTrue(all("--wait" in call and "--no-build" in call for call in starts))
        self.assertFalse(result["images_rebuilt"])
        self.assertTrue((Path(result["configuration_snapshot"]) / "config/images.lock.json").exists())

    def test_apply_clamav_failure_keeps_core_offline(self):
        for stage in ("fingerprint", "preflight", "start"):
            with self.subTest(stage=stage):
                deployment, unused = self.locked_deployment()
                calls = []
                def execute(args, **kwargs):
                    calls.append(args)
                    if stage == "start" and "up" in args:
                        raise DEPLOY.subprocess.CalledProcessError(1, args)
                with patch.object(deployment, "lock"), patch.object(deployment, "fingerprint", side_effect=ValueError("invalid policy") if stage == "fingerprint" else None), patch.object(deployment, "preflight", return_value={"status":"error"} if stage == "preflight" else {"status":"ok", "production_candidate":True}), patch.object(DEPLOY, "run", side_effect=execute):
                    with self.assertRaisesRegex(ValueError, "core remains stopped"):
                        deployment.apply_clamav()
                self.assertEqual(calls[-1][-2:], ["stop", "core"])
                if stage != "start": self.assertFalse(any("up" in args for args in calls))

    def test_apply_clamav_requires_production_candidate(self):
        deployment, unused = self.locked_deployment()
        with patch.object(deployment, "lock"), patch.object(deployment, "fingerprint"), patch.object(deployment, "preflight", return_value={"status":"ok", "production_candidate":False}), patch.object(DEPLOY, "run") as execute:
            with self.assertRaisesRegex(ValueError, "did not approve"):
                deployment.apply_clamav()
        self.assertFalse(any("up" in call.args[0] for call in execute.call_args_list))

    def test_apply_clamav_override_cannot_replace_core_image(self):
        deployment, unused = self.locked_deployment()
        override = self.root / "qa.json"
        override.write_text("{}")
        baseline = {"services":{"core":{"image":"approved", "networks":{"scanner":None}}}}
        changed = {"services":{"core":{"image":"other", "networks":{"scanner":None}}}}
        with patch.object(deployment, "lock"), patch.object(deployment, "compose", return_value=json.dumps(baseline)), patch.object(DEPLOY, "run", return_value=json.dumps(changed)) as execute:
            with self.assertRaisesRegex(ValueError, "protected service configuration"):
                deployment.apply_clamav(override)
        self.assertEqual(execute.call_count, 1)
        self.assertFalse((deployment.state / "changes").exists())

    def test_apply_clamav_override_preserves_base_networks(self):
        deployment, unused = self.locked_deployment()
        override = self.root / "qa.json"
        override.write_text("{}")
        baseline = {"services":{"core":{"image":"approved", "networks":{"scanner":None}}}, "networks":{"scanner":{"internal":True}}}
        changed = {"services":{"core":{"image":"approved", "networks":{"scanner":None}}}, "networks":{"scanner":{"internal":False}}}
        with patch.object(deployment, "lock"), patch.object(deployment, "compose", return_value=json.dumps(baseline)), patch.object(DEPLOY, "run", return_value=json.dumps(changed)):
            with self.assertRaisesRegex(ValueError, "protected network"):
                deployment.apply_clamav(override)

    def test_override_accepts_empty_network_mapping_without_dropping_base(self):
        deployment = DEPLOY.Deployment(self.answers)
        override = self.root / "qa.json"
        override.write_text("{}")
        baseline = {"services":{"admin":{"image":"approved", "networks":{"gateway":None}}}, "networks":{"gateway":{"name":"gateway"}}}
        changed = {"services":{"admin":{"image":"approved", "networks":{"gateway":{}, "qa":{}}}, "qa-client":{"image":"test"}}, "networks":{"gateway":{"name":"gateway"}, "qa":{}}}
        with patch.object(deployment, "compose", return_value=json.dumps(baseline)), patch.object(DEPLOY, "run", return_value=json.dumps(changed)):
            prefix = deployment.change_compose_prefix(override)
        self.assertEqual(prefix[-2:], ["-f", override])

    def test_compose_override_is_rejected_for_other_operations(self):
        deployment = DEPLOY.Deployment(self.answers)
        with self.assertRaisesRegex(ValueError, "only with apply-clamav"):
            deployment.operate("up", compose_override="unreviewed.json")

    def domain_certificate(self, hostname="admin.test.internal"):
        cert, key = self.root / "server.pem", self.root / "server-key.pem"
        DEPLOY.subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                              "-subj", "/CN=" + hostname, "-addext", "subjectAltName=DNS:" + hostname,
                              "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
        return cert, key

    def test_domain_change_rejects_invalid_hostname_before_mutation(self):
        deployment = DEPLOY.Deployment(self.answers)
        for hostname in ("https://admin.test", "admin.test:443", "bad/name", "x;touch", "127.0.0.1", "-bad.test"):
            with self.subTest(hostname=hostname), patch.object(DEPLOY, "run") as execute:
                with self.assertRaises(ValueError): deployment.update_domain("admin", hostname, None, None)
                execute.assert_not_called()

    def test_domain_change_rejects_wrong_certificate_hostname(self):
        deployment = DEPLOY.Deployment(self.answers)
        cert, key = self.domain_certificate()
        with patch.object(deployment, "lock") as lock:
            with self.assertRaisesRegex(ValueError, "does not cover"):
                deployment.update_domain("admin", "other.test.internal", cert, key)
        lock.assert_not_called()

    def test_domain_change_rejects_mismatched_private_key(self):
        deployment = DEPLOY.Deployment(self.answers)
        cert, key = self.domain_certificate()
        other = self.root / "other-key.pem"
        DEPLOY.subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(other)], check=True, capture_output=True)
        with patch.object(deployment, "lock") as lock:
            with self.assertRaisesRegex(ValueError, "do not match"):
                deployment.update_domain("admin", "admin.test.internal", cert, other)
        lock.assert_not_called()

    def test_domain_change_snapshots_config_and_reloads_after_preflight(self):
        for fail_reload in (False, True):
            with self.subTest(fail_reload=fail_reload):
                deployment, lock = self.locked_deployment()
                conf = deployment.config / "admin.conf"
                conf.write_text('server {\n  server_name old.test.internal;\n}\n')
                cert, key = self.domain_certificate()
                real_run = DEPLOY.run
                calls = []
                def execute(args, **kw):
                    if args[0] == "openssl": return real_run(args, **kw)
                    calls.append(args)
                    if fail_reload and args[-1] == "reload":
                        raise DEPLOY.subprocess.CalledProcessError(1, args)
                with patch.object(deployment, "lock", return_value=lock), patch.object(deployment, "change_compose_prefix", return_value=["docker", "compose"]), patch.object(deployment, "apply_clamav", return_value={"status":"ok"}) as apply, patch.object(DEPLOY, "run", side_effect=execute):
                    if fail_reload:
                        with self.assertRaisesRegex(ValueError, "core remains stopped"):
                            deployment.update_domain("admin", "admin.test.internal", cert, key)
                        self.assertEqual(calls[-1][-2:], ["stop", "core"])
                    else:
                        result = deployment.update_domain("admin", "admin.test.internal", cert, key)
                        snapshot = Path(result["domain_snapshot"])
                        self.assertIn("old.test.internal", (snapshot / "config/admin.conf").read_text())
                        self.assertEqual(calls[-1][-3:], ["nginx", "-s", "reload"])
                    apply.assert_called_once()
                self.assertIn("admin.test.internal", conf.read_text())

    def test_signature_refresh_can_repeat_without_chmod_repair(self):
        deployment, lock = self.locked_deployment()
        with patch.object(deployment, "lock", return_value=lock), patch.object(deployment, "offline"), patch.object(deployment, "compose"), patch.object(DEPLOY, "run"):
            deployment.refresh_signatures()
            config = deployment.config / "freshclam.conf"
            original = config.read_text()
            self.assertEqual(config.stat().st_mode & 0o777, 0o444)
            deployment.refresh_signatures()
            self.assertEqual(config.read_text(), original)
            self.assertEqual(config.stat().st_mode & 0o777, 0o444)
        self.assertEqual(list(deployment.config.glob(".freshclam-*")), [])

    def test_restore_rejects_wrong_trusted_digest_before_creating_target(self):
        deployment, unused = self.locked_deployment()
        archive = self.root / "backup.tar"
        archive.write_bytes(b"irrelevant archive")
        target = self.root / "new-restore"
        with patch.object(deployment, "lock"), patch.object(deployment, "offline"), patch.object(deployment, "validate_state"):
            with self.assertRaisesRegex(ValueError, "does not match"):
                deployment.restore(str(archive), "0" * 64, str(target))
        self.assertFalse(target.exists())
        self.assertEqual(archive.read_bytes(), b"irrelevant archive")

    def test_a_restore_drill_stages_the_archive_privately_and_removes_it_afterwards(self):
        """恢复演练的暂存副本：目录 0700、归档一创建就是 0400，演练成功或失败之后都删掉。此前目录 0755、归档按进程
        掩码写成 0644 再 chmod，整份数据库（含还没用过的决定令牌）在复制期间全局可读，演练完也没有人删这个目录
        （2026-12 的安全审计）。"""
        deployment, lock = self.locked_deployment()
        lock["CORE_IMAGE"] = "sha256:" + "9" * 64
        deployment.save_lock(lock)
        deployment.state.mkdir(parents=True, exist_ok=True)
        archive = self.root / "backup.tar"
        archive.write_bytes(b"a consistent backup")
        seen = []

        def fake(args, **kwargs):
            for item in args:
                value = str(item)
                if value.startswith("type=bind,src=") and "archive.tar" in value:      # 每次用到暂存归档时它的目录与权限
                    staged = Path(value[len("type=bind,src="):].split(",")[0])
                    seen.append((DEPLOY.stat.S_IMODE(staged.parent.stat().st_mode), DEPLOY.stat.S_IMODE(staged.stat().st_mode)))
            return '{"status": "ok"}' if kwargs.get("capture") else ""

        def failing(args, **kwargs):
            if "restore" in [str(item) for item in args] and kwargs.get("capture"):
                raise subprocess.CalledProcessError(1, args)
            return fake(args, **kwargs)
        with patch.object(deployment, "lock", return_value=lock), patch.object(deployment, "offline"), \
             patch.object(DEPLOY.os, "umask", return_value=0o022):
            with patch.object(DEPLOY, "run", side_effect=fake):
                result = deployment.restore(str(archive), DEPLOY.sha(archive), str(self.root / "restored"))
            self.assertEqual("ok", result["verification"]["status"])
            self.assertEqual({(0o700, 0o400)}, set(seen))
            self.assertEqual([], list((deployment.state / "restore-inputs").iterdir()))
            with patch.object(DEPLOY, "run", side_effect=failing):
                with self.assertRaises(subprocess.CalledProcessError):
                    deployment.restore(str(archive), DEPLOY.sha(archive), str(self.root / "restored-again"))
            self.assertEqual([], list((deployment.state / "restore-inputs").iterdir()))     # 中途失败也不留下副本

    def test_the_bootstrap_administrators_come_from_the_answers_only(self):
        """应答里省略 SFSS_BOOTSTRAP_ADMINS 时，渲染出的配置里它是空的：环境示例里的占位账号不能因为应答里没有这一项
        就成为引导管理员（首次经 SSO 登录即是平台管理员）（2026-12 的安全审计）。"""
        deployment, lock, fake, base, tls = self.prepare_fixture()
        deployment.values.pop("SFSS_BOOTSTRAP_ADMINS")
        with patch.object(deployment, "lock", return_value=lock), patch.object(DEPLOY, "run", side_effect=fake):
            deployment.render(lock)
            core = dict(line.split("=", 1) for line in (deployment.config / "core.env").read_text().splitlines())
            self.assertEqual("", core["SFSS_BOOTSTRAP_ADMINS"])
            deployment.values["SFSS_BOOTSTRAP_ADMINS"] = " ops-admin , ops-second"
            deployment.render(lock)
            core = dict(line.split("=", 1) for line in (deployment.config / "core.env").read_text().splitlines())
            self.assertEqual("ops-admin,ops-second", core["SFSS_BOOTSTRAP_ADMINS"])
        for example in ("sfss.env.example", "sfss-inbound.env.example", "sfss-outbound.env.example", "sfss-bidirectional.env.example"):
            self.assertNotIn("sfss-admin@example.internal", (ROOT / "deploy" / example).read_text(), example)

    def test_prepare_copies_tls_private_keys_with_their_final_mode_from_the_start(self):
        """prepare() 把网关的 TLS 私钥复制进 0755 的目录：私钥一创建就是 0400（证书 0444），不是先按进程掩码写成 0644、
        等后面的一次性容器再改——那一步失败或被打断，私钥就一直全局可读（2026-12 的安全审计）。"""
        deployment, lock, fake, base, tls = self.prepare_fixture()
        seen = []

        def watch(args, **kwargs):
            if any("/state/tls" in str(item) and "rglob" in str(item) for item in args):    # 改属主与权限的那个容器启动之前
                seen.extend((path.name, DEPLOY.stat.S_IMODE(path.stat().st_mode))
                            for path in sorted((deployment.state / "tls").rglob("*")) if path.is_file())
            return fake(args, **kwargs)
        with patch.object(deployment, "lock", return_value=lock), patch.object(DEPLOY.os, "umask", return_value=0o022), \
             patch.object(DEPLOY, "run", side_effect=watch) as run:
            self.assertEqual("ok", deployment.prepare()["status"])
        self.assertTrue(seen)
        self.assertEqual({0o400}, {mode for name, mode in seen if "key" in name})
        self.assertEqual({0o444}, {mode for name, mode in seen if "key" not in name})


SMOKE = ROOT / "deploy/docker-production-inbound/smoke-test"
SMOKE_DIRECTION = importlib.util.module_from_spec(
    importlib.util.spec_from_file_location("smoke_direction", SMOKE / "direction.py"))
SMOKE_DIRECTION.__loader__.exec_module(SMOKE_DIRECTION)


class SmokeDirectionTests(unittest.TestCase):
    """冒烟按部署方向运行（``smoke.sh --direction``）。direction.py 是各阶段取方向相关命名的唯一来源：它说的必须与
    部署包的 ``direction_profile``、网关模板一致（改了部署包这里先失败），各阶段脚本里不得再出现写死的某一方向的命名。"""

    @staticmethod
    def smoke_module(name):
        """加载一个冒烟脚本（它们互相以顶层模块 import，所以目录要在 sys.path 上）。"""
        sys.path.insert(0, str(SMOKE))
        try:
            spec = importlib.util.spec_from_file_location("smoke_" + name, SMOKE / (name + ".py"))
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
        finally:
            sys.path.remove(str(SMOKE))
            sys.modules.pop("direction", None)

    def test_the_smoke_profile_names_what_the_kit_renders_for_every_direction(self):
        """三个方向（入站、出站、双向）逐一核对：冒烟档案与部署包的方向档案对容器内的目录、蓝区内部主机名、镜像前缀、
        项目名与备份目录的说法一致，网关模板与代理片段的主机名也一致。双向没有“自己的那一条链路”：上传区、下载区与
        上传来源的键是 None，各阶段用 legs() 取两条链路。"""
        for mode, short, upload, download in (("inbound", "in", "green", "red"), ("outbound", "out", "red", "green"),
                                              ("bidirectional", "bi", None, None)):
            with self.subTest(mode=mode):
                smoke, kit = SMOKE_DIRECTION.profile(mode), DEPLOY.direction_profile(mode)
                self.assertEqual((kit["data_dir"], kit["blue_common_name"], kit["image_prefix"], short, kit["project"],
                                  kit["backup_dir"], f"sfss-{mode}.env.example"),
                                 (smoke["data_dir"], smoke["blue_common_name"], smoke["image_prefix"], smoke["short"],
                                  smoke["image_prefix"] + "-production", "/var/backups/" + smoke["image_prefix"],
                                  kit["env_example"]))
                single = upload is not None
                self.assertEqual((upload, download, mode + "_upload_cidrs" if single else None, mode + "_upload" if single else None,
                                  mode + "_download" if single else None),
                                 (smoke["upload_zone"], smoke["download_zone"], smoke["upload_key"],
                                  smoke["upload_permission"], smoke["download_permission"]))
                self.assertIn("server_name " + smoke["blue_common_name"] + ";",
                              (ROOT / f"deploy/nginx/blue-core-{mode}.conf").read_text())
                for zone in SMOKE_DIRECTION.ZONES:
                    gateway = (ROOT / f"deploy/nginx/{zone}-{mode}.conf").read_text()
                    self.assertEqual(1, gateway.count("server_name " + smoke["portal_hosts"][zone] + ";"))
                    self.assertIn(f"include /etc/nginx/sfss-{short}-{zone}-proxy.inc;", gateway)
                    self.assertIn("proxy_ssl_name " + smoke["blue_common_name"] + ";",
                                  (ROOT / f"deploy/nginx/sfss-{short}-{zone}-proxy.inc").read_text())

    def test_legs_name_every_transfer_direction_a_deployment_carries(self):
        """链路是一条传输方向从头到尾。单向部署只有自己那一条，档案上的上传区、下载区与上传来源的键就是它的；双向两条
        都有（先传入、后外发），门户主机名、蓝区名、数据目录仍是部署方向的。"""
        for mode, zones in (("inbound", ("green", "red")), ("outbound", ("red", "green"))):
            profile = SMOKE_DIRECTION.profile(mode)
            leg = SMOKE_DIRECTION.legs(profile)[0]
            self.assertEqual([mode], [item["flow"] for item in SMOKE_DIRECTION.legs(profile)])
            self.assertEqual(zones, (leg["upload_zone"], leg["download_zone"]))
            self.assertEqual([profile[key] for key in ("upload_zone", "download_zone", "upload_key", "upload_permission", "download_permission")],
                             [leg[key] for key in ("upload_zone", "download_zone", "upload_key", "upload_permission", "download_permission")])
        both = SMOKE_DIRECTION.profile("bidirectional")
        self.assertIsNone(both["upload_zone"])                                    # 档案本身不指明链路：两条都在
        legs = SMOKE_DIRECTION.legs(both)
        self.assertEqual([("inbound", "green", "red", "inbound_upload_cidrs", "inbound_upload", "inbound_download"),
                          ("outbound", "red", "green", "outbound_upload_cidrs", "outbound_upload", "outbound_download")],
                         [tuple(leg[key] for key in ("flow", "upload_zone", "download_zone", "upload_key", "upload_permission",
                                                     "download_permission")) for leg in legs])
        self.assertEqual([True, False], [leg["inbound"] for leg in legs])
        for leg in legs:                                                          # 部署方向的命名原样带在每条链路上
            self.assertEqual((both["portal_hosts"], both["blue_common_name"], both["data_dir"], "bidirectional"),
                             (leg["portal_hosts"], leg["blue_common_name"], leg["data_dir"], leg["mode"]))

    def test_the_direction_is_read_from_the_variable_or_the_fixture(self):
        variable = SMOKE_DIRECTION.VARIABLE
        with patch.dict(os.environ, {variable: " Outbound "}):
            self.assertEqual("outbound", SMOKE_DIRECTION.profile()["mode"])
            self.assertEqual("inbound", SMOKE_DIRECTION.profile("inbound")["mode"])
        with patch.dict(os.environ):
            os.environ.pop(variable, None)
            self.assertEqual("inbound", SMOKE_DIRECTION.profile()["mode"])
        with self.assertRaisesRegex(ValueError, "inbound, outbound or bidirectional"):
            SMOKE_DIRECTION.profile("sideways")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "qa.json").write_text(json.dumps({"direction": "outbound"}))
            with patch.dict(os.environ, {variable: "outbound"}):
                smoke = SMOKE_DIRECTION.fixture(root)
                self.assertEqual(("outbound", "red", "green"), (smoke["mode"], smoke["upload_zone"], smoke["download_zone"]))
            with patch.dict(os.environ, {variable: "inbound"}):
                with self.assertRaisesRegex(ValueError, "built for 'outbound'.*says 'inbound'"):
                    SMOKE_DIRECTION.fixture(root)

    def test_prepare_issues_the_fixture_pki_under_the_directions_names(self):
        """夹具的 PKI 按方向起名：蓝区内部证书的 CN 必须就是部署包在该方向下核对的主机名，门户与身份源的证书按各自的
        主机名（真正的 OpenSSL，不需要 Docker）。"""
        prepare = self.smoke_module("prepare")
        for mode in ("inbound", "outbound", "bidirectional"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                smoke = SMOKE_DIRECTION.profile(mode)
                prepare.prepare(root, smoke)

                def issued(path):
                    return subprocess.run(["openssl", "x509", "-in", str(root / "tls" / path), "-noout", "-subject",
                                           "-ext", "subjectAltName", "-nameopt", "RFC2253"],
                                          check=True, capture_output=True, text=True).stdout
                blue = issued("blue/server.pem")
                self.assertIn("subject=CN=" + smoke["blue_common_name"], blue)
                self.assertIn("DNS:" + smoke["blue_common_name"], blue)
                self.assertIn("subject=CN=" + smoke["keycloak_host"], issued("fixture-keycloak/server.pem"))
                self.assertIn("subject=CN=" + SMOKE_DIRECTION.LANDING_HOST, issued("landing/server.pem"))
                for zone, hostname in smoke["portal_hosts"].items():
                    self.assertIn("subject=CN=" + hostname, issued(zone + "/server.pem"))
                    self.assertIn("subject=CN=sfss-" + zone + "-gateway", issued(zone + "/client.pem"))
                # Every role directory the kit's prepare() reads (TLS_FILES, plus the landing entry the fixture enables)
                # and the fixture's own two: the tree is the same for either direction.
                self.assertEqual(sorted([*DEPLOY.TLS_FILES, "landing", "clients", "fixture-keycloak"]),
                                 sorted(path.name for path in (root / "tls").iterdir()))

    def test_stage_scripts_take_every_direction_specific_name_from_the_profile(self):
        forbidden = ("-in.sfss", "-out.sfss", "blue-in", "blue-out", "sfss-inbound", "sfss-outbound", "inbound_upload",
                     "outbound_upload", "inbound_download", "outbound_download")
        stages = {"harness.py", "flow.py", "gateway_health.py", "operations.py", "access_policy.py", "approval_workflow.py",
                  "scanner_policy.py", "release_upgrade.py"}
        self.assertTrue(stages <= {path.name for path in SMOKE.glob("*.py")})
        for path in sorted(SMOKE.glob("*.py")):
            text = path.read_text()
            if path.name != "direction.py":
                for token in forbidden:
                    self.assertNotIn(token, text, f"{path.name} hard-codes {token}: take it from direction.py")
            if path.name in stages - {"harness.py", "prepare.py"}:
                self.assertRegex(text, r"fixture\((self\.)?root\)", f"{path.name} does not take the direction from the fixture")
        self.assertIn("prepare(root, direction)", (SMOKE / "prepare.py").read_text())
        harness = (SMOKE / "harness.py").read_text()
        self.assertIn('"--direction", choices=MODES, default="inbound"', harness)
        self.assertIn('values["SFSS_DEPLOYMENT_MODE"] = direction["mode"]', harness)     # the kit renders by this line
        self.assertIn('"direction":direction["mode"]', harness)                          # the stages read it from qa.json

    def test_the_release_upgrade_stage_runs_last(self):
        """阶段顺序固定，原地升级排在最后：它换掉运行中的核心，之后的操作都得用新发布包自己的工具目录。"""
        order = re.findall(r'run\(\[sys\.executable, package / "smoke-test/([a-z_]+\.py)"', (SMOKE / "harness.py").read_text())
        self.assertEqual(["flow.py", "gateway_health.py", "operations.py", "access_policy.py", "approval_workflow.py",
                          "scanner_policy.py", "release_upgrade.py"], order)


if __name__ == "__main__":
    unittest.main()


class LandingConfigTests(unittest.TestCase):
    """入口分发（严格模式）：只按来源网段跳转，渲染产物可被静态审计。"""

    def setUp(self):
        self.values = {
            "LANDING_DOMAIN": "sfss.cddk.cn",
            "LANDING_GREEN_URL": "https://public.sfss.cddk.cn:40385/green",
            "LANDING_RED_URL": "https://ic.sfss.cddk.cn:41235/red",
            "LANDING_ADMIN_URL": "https://admin.sfss.cddk.cn:44179/admin",
            "LANDING_GREEN_CIDRS": "10.1.0.0/24, 10.1.4.0/22",
            "LANDING_RED_CIDRS": "10.2.0.0/24",
        }
        self.admin_cidrs = ["10.20.10.0/24", "127.0.0.1/32"]

    def render(self):
        return DEPLOY.landing_config(self.values, self.admin_cidrs)

    def test_render_maps_source_network_to_portal_and_refuses_everything_else(self):
        config = self.render()
        self.assertIn("server_name sfss.cddk.cn;", config)
        for line in ("10.1.0.0/24 green;", "10.1.4.0/22 green;", "10.2.0.0/24 red;",
                     "10.20.10.0/24 1;", "127.0.0.1/32 1;"):
            self.assertIn(line, config)
        self.assertIn("return 302 https://public.sfss.cddk.cn:40385/green;", config)
        self.assertIn("return 302 https://ic.sfss.cddk.cn:41235/red;", config)
        self.assertIn("return 302 https://admin.sfss.cddk.cn:44179/admin;", config)
        root = config[config.index("location = / {"):config.index("location = /admin {")]
        self.assertIn('return 403', root)            # 来源不明：拒绝，没有选择页
        admin = config[config.index("location = /admin {"):config.rindex("location / {")]
        self.assertIn('return 404', admin)           # 非管理网段：与任意路径同样 404
        self.assertNotIn("%%", config)

    def test_entry_has_no_backend_no_content_and_rejects_foreign_sni(self):
        rendered = self.render()
        directives = [line.strip() for line in rendered.splitlines()
                      if line.strip() and not line.strip().startswith("#")]
        # 结构守卫：注释之外的第一条指令必须是块头。占位符若在注释里被展开成多行，
        # 会把后续内容“撑”到注释之外，变成 http 级的裸指令（nginx -t 才能发现的那种错误）。
        self.assertTrue(directives[0].startswith("geo "), directives[0])
        # 每一条来源网段映射都必须落在对应的 geo 块内部
        zone_block = rendered[rendered.index("geo $sfss_landing_zone {"):]
        zone_block = zone_block[:zone_block.index("\n    }")]
        admin_block = rendered[rendered.index("geo $sfss_landing_admin {"):]
        admin_block = admin_block[:admin_block.index("\n    }")]
        for line in directives:
            if " green;" in line or " red;" in line:
                self.assertIn(line, zone_block)
            if line.endswith(" 1;") and "/" in line.split()[0]:
                self.assertIn(line, admin_block)
        config = "\n".join(directives)
        for forbidden in ("proxy_pass", "include ", " root ", "/v1", "auth_request", "X-Forwarded-For", "real_ip_header"):
            self.assertNotIn(forbidden, config, forbidden)
        self.assertIn("ssl_reject_handshake on;", config)
        self.assertEqual(2, config.count("listen 8443 ssl"))
        self.assertNotIn("listen 443", config)
        # 方法门在 server 级（rewrite 阶段先于 location 执行），非 GET/HEAD 一律 405
        self.assertLess(config.index("sfss_landing_method_allowed = 0"), config.index("location = / {"))
        for header in ("Strict-Transport-Security", "X-Content-Type-Options", "Referrer-Policy",
                       "Content-Security-Policy \"default-src 'none'", "Cache-Control \"no-store\""):
            self.assertIn(header, config)
        self.assertIn("client_max_body_size 1k;", config)

    def test_rejects_unsafe_or_ambiguous_configuration(self):
        cases = {
            "LANDING_GREEN_URL": ("http://public.sfss.cddk.cn/green", "https"),
            "LANDING_RED_URL": ("https://ic.sfss.cddk.cn/red?next=/admin", "plain https"),
            "LANDING_ADMIN_URL": ("https://admin.sfss.cddk.cn/admin#x", "plain https"),
            "LANDING_DOMAIN": ("sfss.cddk.cn", None),
        }
        for key, (value, message) in cases.items():
            if message is None:
                continue
            with self.subTest(key=key, value=value):
                original = self.values[key]
                self.values[key] = value
                with self.assertRaisesRegex(ValueError, message):
                    self.render()
                self.values[key] = original
        # 门户主机名不得与入口相同 / 不得两两相同
        self.values["LANDING_GREEN_URL"] = "https://sfss.cddk.cn/green"
        with self.assertRaisesRegex(ValueError, "must differ"):
            self.render()
        self.values["LANDING_GREEN_URL"] = "https://ic.sfss.cddk.cn/green"
        with self.assertRaisesRegex(ValueError, "distinct"):
            self.render()
        self.values["LANDING_GREEN_URL"] = "https://public.sfss.cddk.cn/green"

    def test_rejects_source_network_mistakes(self):
        for key, value, message in (
            ("LANDING_GREEN_CIDRS", "10.2.0.0/22", "overlap"),   # 包住整个红区网段
            ("LANDING_RED_CIDRS", "10.1.4.0/23", "overlap"),     # 与绿区 10.1.4.0/22 交叉
            ("LANDING_GREEN_CIDRS", "0.0.0.0/0", "all addresses"),
            ("LANDING_GREEN_CIDRS", "", "at least one"),
            ("LANDING_GREEN_CIDRS", "10.1.0.0/99", "invalid CIDR"),
        ):
            with self.subTest(key=key, value=value):
                original = self.values[key]
                self.values[key] = value
                with self.assertRaisesRegex(ValueError, message):
                    self.render()
                self.values[key] = original
        with self.assertRaisesRegex(ValueError, "all addresses"):
            DEPLOY.landing_config(self.values, ["0.0.0.0/0"])
        for bad in ("127.0.0.1", "https://sfss.cddk.cn", "sfss..cn", "-bad.sfss.cddk.cn"):
            with self.subTest(domain=bad), self.assertRaises(ValueError):
                DEPLOY.landing_config({**self.values, "LANDING_DOMAIN": bad}, self.admin_cidrs)

    def test_deployment_only_carries_landing_when_configured(self):
        base = {"HOST_STATE_DIR": "/tmp/sfss-landing-test/state", "HOST_SECRETS_DIR": "/tmp/sfss-landing-test/secrets",
                "HOST_TLS_DIR": "/tmp/sfss-landing-test/pki"}
        def deployment(extra):
            answers = Path(tempfile.mkdtemp()) / "answers.env"
            answers.write_text("".join(f"{key}={value}\n" for key, value in {**base, **extra}.items()))
            return DEPLOY.Deployment(answers)
        self.assertNotIn("landing", deployment({}).tls_files())
        self.assertFalse(deployment({}).landing_enabled())
        with self.assertRaisesRegex(ValueError, "distinct"):
            deployment({"LANDING_DOMAIN": "sfss.cddk.cn", "LANDING_PORT": "8443", "GREEN_PORT": "8443"})
        enabled = deployment({"LANDING_DOMAIN": "sfss.cddk.cn", "LANDING_PORT": "9443", "GREEN_PORT": "8443"})
        self.assertTrue(enabled.landing_enabled())
        self.assertIn("landing", enabled.tls_files())

    def test_landing_network_subnet_is_reviewed_and_configurable(self):
        base = {"HOST_STATE_DIR": "/tmp/sfss-landing-subnet/state", "HOST_SECRETS_DIR": "/tmp/sfss-landing-subnet/secrets",
                "HOST_TLS_DIR": "/tmp/sfss-landing-subnet/pki"}
        def deployment(extra):
            answers = Path(tempfile.mkdtemp()) / "answers.env"
            answers.write_text("".join(f"{key}={value}\n" for key, value in {**base, **extra}.items()))
            return DEPLOY.Deployment(answers)
        self.assertEqual(deployment({}).values["LANDING_SUBNET"], "172.29.13.0/24")
        self.assertEqual(deployment({"LANDING_SUBNET": "10.99.0.0/24"}).values["LANDING_SUBNET"], "10.99.0.0/24")
        with self.assertRaisesRegex(ValueError, "at least 16 addresses"):
            deployment({"LANDING_SUBNET": "10.99.0.0/29"})
        with self.assertRaises(ValueError):
            deployment({"LANDING_SUBNET": "2001:db8::/64"})

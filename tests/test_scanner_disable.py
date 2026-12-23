"""病毒扫描开关：生产模式默认必须启用 ClamAV，只有部署在应答文件里明确授权时管理台才能关闭。

规则只有一处判定（scanner_policy.required_scanner_errors）；这里验证使用它的四个地方行为一致——
启动校验、管理台保存、服务启动时读取数据库里保存的组合、离线预检——以及关闭期间接口如实报告状态。
"""
import hashlib
import json
import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from sfss import labels
from sfss.config import Settings
from sfss.db import Store
from sfss.operations import preflight
from sfss.scanner_policy import required_scanner_errors
from sfss.server import create_runtime
from tests import test_http

JSON = {"Content-Type": "application/json"}
SCANNER_STATUS = "病毒扫描已关闭，病毒库更新不可用。"


class StubScanner:
    """测试机上没有 YARA 可执行程序：用健康检查恒为通过的替身代替扫描器适配器，名称和规则路径可控。"""

    def __init__(self, name, rules_path=""):
        self.name, self.rules_path = name, rules_path

    def health(self):
        return SimpleNamespace(scanner=self.name, status="clean", detail="stub")


def stub_scanners(names, host, port, yara_rules, **kwargs):
    return [StubScanner(name.strip(), yara_rules) for name in names.split(",") if name.strip()]


def production_settings(folder, saved_scanners="yara", **changes):
    """一份完整合法的生产配置，数据目录是全新的临时目录，模拟“管理员已经把病毒扫描关掉、数据库里保存着这个组合”。"""
    root = Path(folder)
    root.chmod(0o700)
    store = Store(root / "sfss.db")
    if saved_scanners is not None:
        store.set_config("scanners", saved_scanners, "test")
    # 部署工具在真实环境里把数据目录收紧为 0700/0600（服务账号私有）；核心启动时会校验这一点。
    for path in root.rglob("*"):
        path.chmod(0o700 if path.is_dir() else 0o600)
    manifest, sso, rules = root / "manifest-hmac.key", root / "sso-client.secret", root / "rules.yar"
    manifest.write_text("m" * 32 + "\n", encoding="utf-8")
    sso.write_text("s" * 64 + "\n", encoding="utf-8")
    rules.write_text("rule empty { condition: false }\n", encoding="utf-8")
    for path in (manifest, sso, rules):
        path.chmod(0o600)
    candidate = replace(
        Settings(data_dir=root), environment="production", deployment_mode="inbound",
        auth_backend="oidc", dev_tokens_enabled=False, scanners="clamav",
        require_trusted_proxy=True, trusted_zone_proxy_cidrs="127.0.0.1/32", require_forwarded_https=True,
        manifest_hmac_key="m" * 32, manifest_hmac_key_file=str(manifest), allow_basic_auth=False,
        bootstrap_admins="admin", sso_issuer_url="https://sso.example.internal/realms/sfss",
        sso_redirect_uris="https://green.example.internal:8443/v1/auth/sso/callback",
        sso_client_secret_file=str(sso), allow_local_approval=False, release_id="test-release",
        session_ttl_seconds=3600, session_idle_seconds=900, max_sessions_per_user=3,
        expected_python_version="3.12.12", expected_config_sha256="0" * 64,
        yara_rules=str(rules), yara_rules_sha256=hashlib.sha256(rules.read_bytes()).hexdigest(), **changes)
    return replace(candidate, expected_config_sha256=candidate.configuration_fingerprint(
        store.all("SELECT key,value FROM system_config ORDER BY key")))


class RequiredScannerRuleTests(unittest.TestCase):
    def settings(self, **changes):
        with tempfile.TemporaryDirectory() as folder:
            base = Settings(data_dir=Path(folder))
        return replace(base, **changes)

    def test_production_requires_clamav_by_default_and_never_allows_mock(self):
        settings = self.settings(environment="production")
        self.assertEqual([], required_scanner_errors(settings, "clamav,yara"))
        self.assertEqual([], required_scanner_errors(settings, " clamav "))
        error = required_scanner_errors(settings, "yara")
        self.assertEqual(["production scanners must include clamav; switching virus scanning off from the console "
                          "requires SFSS_ALLOW_CLAMAV_DISABLE in the deployment answers"], error)
        self.assertEqual(["production scanners must exclude mock"], required_scanner_errors(settings, "mock,clamav"))
        self.assertEqual(["production scanners must exclude mock", error[0]], required_scanner_errors(settings, "mock, "))
        self.assertEqual(["at least one scanner is required"], required_scanner_errors(settings, ""))

    def test_the_deployment_grant_lets_clamav_go_and_changes_the_sealed_configuration(self):
        granted = self.settings(environment="production", allow_clamav_disable=True)
        self.assertEqual([], required_scanner_errors(granted, "yara"))
        self.assertEqual([], required_scanner_errors(granted, "clamav,yara"))
        self.assertEqual(["production scanners must exclude mock"], required_scanner_errors(granted, "mock,yara"))
        self.assertTrue(required_scanner_errors(granted, " "))
        # 授权本身属于封存的配置：改它指纹就变，主机必须重新封存
        base = self.settings(environment="production")
        self.assertNotEqual(base.configuration_fingerprint(()),
                            replace(base, allow_clamav_disable=True).configuration_fingerprint(()))

    def test_other_environments_are_not_restricted(self):
        settings = self.settings()
        for names in ("mock", "yara", "", "mock,clamav"):
            self.assertEqual([], required_scanner_errors(settings, names), names)

    def test_the_grant_is_read_from_the_environment_and_is_off_unless_stated(self):
        for value, expected in (("yes", True), ("1", True), (" TRUE ", True), ("", False), ("no", False), ("off", False)):
            with self.subTest(value=value), patch.dict("os.environ", {"SFSS_ALLOW_CLAMAV_DISABLE": value}):
                self.assertEqual(expected, Settings.from_env().allow_clamav_disable)
        environment = {key: value for key, value in os.environ.items() if key != "SFSS_ALLOW_CLAMAV_DISABLE"}
        with patch.dict("os.environ", environment, clear=True):
            self.assertFalse(Settings.from_env().allow_clamav_disable)

    def test_startup_validation_uses_the_same_rule(self):
        def errors(**changes):
            try:
                self.settings(environment="production", **changes).validate()
            except ValueError as exc:
                return str(exc)
            return ""
        self.assertIn("production scanners must include clamav", errors(scanners="yara"))
        self.assertNotIn("production scanners must include clamav", errors(scanners="yara", allow_clamav_disable=True))
        self.assertIn("production scanners must exclude mock",
                      errors(scanners="mock,clamav", allow_clamav_disable=True))

    def test_the_console_wording_is_served_by_the_api(self):
        wording = labels.vocabulary()["virus_scanning"]
        self.assertEqual({"option", "option_hint", "scanner_status"}, set(wording))   # 页面顶部的提示已去掉，没有对应的词汇
        self.assertEqual(SCANNER_STATUS, wording["scanner_status"])
        self.assertIn("不经 ClamAV 查杀", wording["option_hint"])


class StartupAndPreflightTests(unittest.TestCase):
    def settings(self, **changes):
        """每个场景各用一个全新的数据目录。"""
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        return production_settings(temp.name, **changes)

    def test_the_core_refuses_to_start_while_virus_scanning_is_off_and_the_grant_is_gone(self):
        with patch("sfss.config.platform.python_version", return_value="3.12.12"), \
             patch("sfss.server.build_scanners", stub_scanners):
            # 数据库里保存的组合是“已关闭病毒扫描”，而部署没有授权（或授权被收回）：拒绝启动，不悄悄沿用
            with self.assertRaisesRegex(ValueError, "unsafe persisted production scanner configuration.*must include clamav"):
                create_runtime(self.settings())
            with self.assertRaisesRegex(ValueError, "unsafe persisted production scanner configuration.*exclude mock"):
                create_runtime(self.settings(saved_scanners="mock,yara", allow_clamav_disable=True))
            service = create_runtime(self.settings(allow_clamav_disable=True))
        self.assertEqual(["yara"], [scanner.name for scanner in service.scanners])
        self.assertEqual({"enabled": False, "may_disable": True}, service.virus_scanning_state())

    def test_preflight_judges_the_saved_combination_the_same_way(self):
        with patch("sfss.operations.build_scanners", stub_scanners):
            refused = preflight(self.settings())
            self.assertIn("scanners", refused["failed_checks"])
            self.assertEqual("error", refused["checks"]["scanners"]["status"])
            self.assertIn("must include clamav", refused["checks"]["scanners"]["policy_errors"][0])
            allowed = preflight(self.settings(allow_clamav_disable=True))
            self.assertEqual([], allowed["checks"]["scanners"]["policy_errors"])
            self.assertEqual("ok", allowed["checks"]["scanners"]["status"])
            self.assertNotIn("scanners", allowed["failed_checks"])
            self.assertIn("scanners", preflight(
                self.settings(saved_scanners="mock,yara", allow_clamav_disable=True))["failed_checks"])
            self.assertNotIn("scanners", preflight(self.settings(saved_scanners="clamav,yara"))["failed_checks"])


class VirusScanningSwitchTests(unittest.TestCase):
    request = test_http.HttpTest.request
    admin_token = test_http.HttpTest.admin_token
    restart_with = test_http.HttpTest.restart_with
    tearDown = test_http.HttpTest.tearDown

    def setUp(self):
        test_http.HttpTest.setUp(self)
        self.rules = Path(self.temp.name) / "rules.yar"          # 生产模式会核对 YARA 规则文件的身份，必须真实存在
        self.addCleanup(setattr, self.service, "scanners", self.service.scanners)
        self.addCleanup(setattr, self.service, "settings", self.service.settings)

    def production(self, **changes):
        """让正在运行的服务按生产模式工作，并把数据库里当前的配置封存为“已接受”。

        生产模式禁止本地口令登录，所以管理员会话要在切换之前取得（之后的请求靠已有会话）。
        """
        self.token = self.admin_token()
        self.rules.write_text("rule empty { condition: false }\n", encoding="utf-8")
        secret = Path(self.temp.name) / "runtime-manifest.key"
        secret.write_text("m" * 32, encoding="utf-8")
        secret.chmod(0o600)
        candidate = replace(self.service.settings, environment="production", manifest_hmac_key="m" * 32,
                            manifest_hmac_key_file=str(secret), expected_config_sha256="0" * 64, **changes)
        self.restart_with(replace(candidate, expected_config_sha256=candidate.configuration_fingerprint(
            self.service.store.all("SELECT key,value FROM system_config ORDER BY key"))))

    def accept(self):
        """相当于主机上执行 fingerprint 后重启：新配置被接受，服务按保存的扫描器组合重新启动。"""
        settings = self.service.settings
        self.restart_with(replace(settings, expected_config_sha256=settings.configuration_fingerprint(
            self.service.store.all("SELECT key,value FROM system_config ORDER BY key"))))

    def admin(self, method, path, payload=None):
        body = json.dumps(payload).encode() if payload is not None else b""
        status, _, payload = self.request(method, path, body, {
            "Authorization": f"Bearer {self.token}", **JSON, "Content-Length": str(len(body))})
        return status, (json.loads(payload) if payload else None)

    def me(self):
        status, _, payload = self.request("GET", "/v1/me", headers={"Authorization": "Bearer a"})
        self.assertEqual(200, status)
        return json.loads(payload)

    def save_scanners(self, names):
        """管理台「传输配置」保存：其余各项带合法值，每次只改扫描器组合。返回 (保存前读到的配置, 状态码, 应答)。"""
        status, config = self.admin("GET", "/v1/admin/config")
        self.assertEqual(200, status)
        status, payload = self.admin("PUT", "/v1/admin/config", {
            "retention_hours": 24, "max_upload_mb": 100, "multipart_chunk_mb": 1, "upload_session_hours": 24,
            "max_active_uploads_per_user": 4, "max_staged_gb_per_user": 1, "min_free_gb": 1,
            "scanners": names, "clamav_host": config["clamav_host"], "clamav_port": config["clamav_port"],
            "yara_rules": str(self.rules)})
        return config, status, payload

    def data_plane(self):
        return self.request("GET", "/v1/objects", headers={"Authorization": "Bearer a", "X-SFSS-Zone": "green"})[0]

    def test_production_refuses_to_drop_clamav_unless_the_deployment_grants_it(self):
        self.production()
        with patch("sfss.server.build_scanners", stub_scanners):
            config, status, _ = self.save_scanners("clamav,yara")                 # 组合里有 ClamAV：不需要授权
            self.assertEqual(200, status)
            self.assertIs(config["allow_clamav_disable"], False)                  # 部署没有授权：页面不放开“关闭病毒扫描”
        self.accept()
        self.assertEqual({"enabled": True, "may_disable": False}, self.me()["virus_scanning"])
        with patch("sfss.server.build_scanners", stub_scanners):
            for names, reason in (("yara", "must include clamav"), ("", "scanner list must contain")):   # 关掉病毒扫描 / 一个扫描器都不留
                _, status, refused = self.save_scanners(names)
                self.assertEqual(400, status, names)
                self.assertIn(reason, refused["error"])
            _, status, refused = self.save_scanners("mock,clamav")
        self.assertEqual(400, status)
        self.assertIn("exclude mock", refused["error"])
        self.assertEqual(["clamav", "yara"], [scanner.name for scanner in self.service.scanners])   # 被拒绝的保存不改变任何东西
        self.assertEqual(200, self.data_plane())

    def test_the_grant_lets_the_administrator_switch_virus_scanning_off_and_on_again(self):
        self.production(allow_clamav_disable=True)
        with patch("sfss.server.build_scanners", stub_scanners):
            self.save_scanners("clamav,yara")
        self.accept()
        self.assertEqual({"enabled": True, "may_disable": True}, self.me()["virus_scanning"])
        with patch("sfss.server.build_scanners", stub_scanners):
            config, status, saved = self.save_scanners("yara")
            self.assertTrue(config["allow_clamav_disable"])                       # 页面据此放开“关闭病毒扫描”选项
            self.assertEqual((200, "staged", False, "unchanged"),
                             (status, saved["status"], saved["configuration_accepted"], saved["clamav_policy_status"]))
            self.assertEqual(["yara"], [scanner.name for scanner in self.service.scanners])
        me = self.me()
        self.assertEqual({"enabled": False, "may_disable": True}, me["virus_scanning"])
        self.assertEqual(SCANNER_STATUS, me["labels"]["virus_scanning"]["scanner_status"])   # 「扫描器」页的状态文字由接口下发
        self.assertEqual(503, self.data_plane())                                    # 和其他配置变更一样：封存前数据面关闭
        event = self.service.store.one(
            "SELECT details FROM audit_events WHERE action='admin.config.update' ORDER BY id DESC LIMIT 1")
        self.assertEqual(("staged", "yara"), (json.loads(event["details"])["configuration_status"],
                                             json.loads(event["details"])["scanners"]))
        self.accept()
        self.assertEqual(200, self.data_plane())
        with patch("sfss.server.build_scanners", stub_scanners):
            self.save_scanners("clamav,yara")                                       # 重新开启
            _, status, refused = self.save_scanners("mock,yara")                    # 授权不等于放开 mock
        self.assertEqual(400, status)
        self.assertIn("exclude mock", refused["error"])
        self.accept()
        self.assertEqual({"enabled": True, "may_disable": True}, self.me()["virus_scanning"])


if __name__ == "__main__":
    unittest.main()

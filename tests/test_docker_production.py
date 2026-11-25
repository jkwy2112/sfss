"""Deployment guard tests that do not require a Docker daemon."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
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

    def test_keycloak_bootstrap_requires_exact_callbacks_and_preserves_existing_realm(self):
        callbacks = ["https://green.example/v1/auth/sso/callback",
                     "https://red.example:8444/v1/auth/sso/callback"]
        self.values.update({"SFSS_SSO_ISSUER_URL": "https://id.example/realms/sfss",
                            "SFSS_SSO_REDIRECT_URIS": ",".join(callbacks)})
        self.write_answers()
        deployment = DEPLOY.Deployment(self.answers)
        deployment.config.mkdir(parents=True)
        lock = {"SSO_IMAGE": "locked", "PYTHON_IMAGE": "locked"}
        with self.assertRaisesRegex(ValueError, "lock-sso"):
            deployment.sso_redirect_uris({})
        secret = "a" * 32
        with patch.object(DEPLOY, "run", return_value=secret) as run:
            self.assertTrue(deployment.ensure_sso_bootstrap(lock))
            self.assertNotIn(secret, repr(run.call_args))
        realm_file = deployment.config / "keycloak-realm.json"
        realm = json.loads(realm_file.read_text())
        self.assertEqual(callbacks, realm["clients"][0]["redirectUris"])
        self.assertEqual("S256", realm["clients"][0]["attributes"]["pkce.code.challenge.method"])
        self.assertFalse(realm["clients"][0]["directAccessGrantsEnabled"])
        self.assertEqual(0o700, deployment.config.stat().st_mode & 0o777)
        with patch.object(DEPLOY, "run") as run:
            self.assertFalse(deployment.ensure_sso_bootstrap(lock))
            run.assert_not_called()
        self.assertEqual(realm, json.loads(realm_file.read_text()))
        for invalid in ("https://*.example/v1/auth/sso/callback",
                        "http://green.example/v1/auth/sso/callback",
                        "https://green.example/v1/auth/sso/callback?extra"):
            deployment.values["SFSS_SSO_REDIRECT_URIS"] = invalid
            with self.assertRaisesRegex(ValueError, "exact HTTPS"):
                deployment.sso_redirect_uris(lock)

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

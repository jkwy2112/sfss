"""配置待应用的提示（2026-12-19）。

生产模式下，封存配置（传输配置、内容类型白名单、存储后端、扫描器组合……）保存之后，数据面被拒绝（503），直到停服 →
重新封存 → 启动。/v1/me 给平台管理员下发 configuration_state：是否已接受、原因的类别与说明、本次启动以来管理台做过的
封存配置修改；管理台顶部据此显示持续的提示。此前只有一个几秒就消失的提示。
"""
import hashlib
import io
import json
import tempfile
import time
import unittest
from dataclasses import replace
from email.message import Message
from pathlib import Path
from types import MethodType
from unittest.mock import patch

from sfss import labels
from sfss.auth import LocalAuthenticator
from sfss.config import Settings
from sfss.db import Store
from sfss.jobs import InlineJobQueue
from sfss.scanners import MockScanner, YaraScanner
from sfss.server import make_handler
from sfss.service import SFSSService


def sealed_change(store, action, actor="admin"):
    """管理台保存封存配置时写的那条审计（与 server.py 的三个保存接口同动作名）。"""
    store.audit(request_id=f"{action}-{time.time_ns()}", actor=actor, action=action, object_id=None, outcome="success",
                source_zone="local", remote_addr="127.0.0.1", details={})


class ConfigurationStateCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.settings = Settings(data_dir=root, retention_seconds=60)
        self.store = Store(root / "sfss.db")
        self.store.ensure_user("admin", True)
        self.store.ensure_user("alice")
        self.service = SFSSService(self.settings, self.store, [MockScanner()], InlineJobQueue())
        self.handler_type = make_handler(self.service, LocalAuthenticator({"a": "alice"}, {"admin": "admin123"}, self.store))

    def tearDown(self):
        self.temp.cleanup()

    def request(self, method, path, body=None, headers=None):
        handler = object.__new__(self.handler_type)
        handler.path = path
        handler.client_address = ("127.0.0.1", 12345)
        handler.rfile = io.BytesIO(body or b"")
        handler.wfile = io.BytesIO()
        handler.headers = Message()
        for key, value in (headers or {}).items():
            handler.headers[key] = value                 # Message 的赋值是追加：同一个头只能设一次
        if body is not None and "Content-Length" not in (headers or {}):
            handler.headers["Content-Length"] = str(len(body))
        captured = {"status": None}
        handler.send_response = MethodType(lambda this, status: captured.update(status=status), handler)
        handler.send_header = MethodType(lambda this, key, value: None, handler)
        handler.end_headers = MethodType(lambda this: None, handler)
        handler.handle_method(method)
        return captured["status"], handler.wfile.getvalue()

    def production_service(self):
        """生产模式、配置指纹已封存的服务（与 test_service 的 secure_production_settings 同一套值）。"""
        root = self.settings.data_dir
        sso_secret, key_file = root / "sso-client.secret", root / "manifest-hmac.key"
        sso_secret.write_text("s" * 64 + "\n", encoding="utf-8"); sso_secret.chmod(0o600)
        key_file.write_text("x" * 32, encoding="utf-8"); key_file.chmod(0o600)
        candidate = replace(
            self.settings, environment="production", deployment_mode="inbound",
            auth_backend="oidc", dev_tokens_enabled=False, scanners="clamav",
            require_trusted_proxy=True, trusted_zone_proxy_cidrs="127.0.0.1/32", require_forwarded_https=True,
            manifest_hmac_key="x" * 32, manifest_hmac_key_file=str(key_file), allow_basic_auth=False, bootstrap_admins="admin",
            sso_issuer_url="https://sso.example.internal/realms/sfss", sso_client_secret_file=str(sso_secret),
            sso_redirect_uris="https://green.example.internal:8443/v1/auth/sso/callback",
            allow_local_approval=False, release_id="test-release", session_ttl_seconds=3600, session_idle_seconds=900,
            max_sessions_per_user=3, expected_python_version="3.12.12", expected_config_sha256="0" * 64)
        sealed = replace(candidate, expected_config_sha256=candidate.configuration_fingerprint(
            self.store.all("SELECT key,value FROM system_config ORDER BY key")))
        return SFSSService(sealed, self.store, [MockScanner()], InlineJobQueue())

    def fingerprint(self, service):
        return service.settings.configuration_fingerprint(service.settings.sealed_configuration(self.store))


class ConfigurationStateTest(ConfigurationStateCase):
    def test_an_accepted_production_runtime_reports_nothing_to_do(self):
        service = self.production_service()
        self.assertEqual([], service.runtime_acceptance_errors())
        state = service.configuration_state()
        self.assertEqual([state["accepted"], state["reasons"], state["changes"]], [True, [], []])
        self.assertEqual(state["started_at"], int(service.started_at))

    def test_saving_a_sealed_setting_leaves_the_data_plane_closed_until_the_reseal(self):
        service = self.production_service()
        self.store.set_config("custom_content_types", json.dumps([
            {"magic_hex": "edabeedb", "media_type": "application/x-rpm", "extension": ".rpm", "label": "RPM 软件包"}]), "admin")
        sealed_change(self.store, "admin.content_types.update", "wangwei1")
        state = service.configuration_state()
        self.assertEqual(state["accepted"], False)
        self.assertEqual([reason["kind"] for reason in state["reasons"]], ["fingerprint"])
        self.assertEqual(state["reasons"][0]["detail"], "effective configuration fingerprint drifted")
        self.assertEqual([(change["action"], change["actor"]) for change in state["changes"]], [("admin.content_types.update", "wangwei1")])
        self.assertEqual(service.runtime_acceptance_errors(), ["effective configuration fingerprint drifted"],
                         "the guard that closes the data plane is unchanged")
        # 重新封存：指纹对上了，提示随之消失，也不再列出修改
        service.settings = replace(service.settings, expected_config_sha256=self.fingerprint(service))
        state = service.configuration_state()
        self.assertEqual([state["accepted"], state["reasons"], state["changes"]], [True, [], []])

    def test_only_changes_made_since_this_start_are_listed(self):
        service = self.production_service()
        sealed_change(self.store, "admin.config.update", "alice")            # 上一次运行期间改的，早已封存
        first_at = self.store.one("SELECT timestamp FROM audit_events ORDER BY id DESC LIMIT 1")["timestamp"]
        service.started_at = float(first_at + 1)                                # 这次启动发生在那次修改之后
        self.store.set_config("scanners", "yara", "admin")
        with patch("time.time", return_value=first_at + 5):                    # 这次运行期间的修改（审计是只追加的，只能给时间）
            sealed_change(self.store, "admin.config.update", "bob")
        state = service.configuration_state()
        self.assertEqual([change["actor"] for change in state["changes"]], ["bob"])

    def test_a_drift_without_a_console_change_says_so(self):
        service = self.production_service()
        self.store.set_config("max_upload_bytes", "1024", "host-operator")    # 主机上直接改的库：没有管理台的审计记录
        state = service.configuration_state()
        self.assertEqual([state["accepted"], state["changes"]], [False, []])

    def test_a_changed_trusted_file_is_told_apart_from_a_pending_change(self):
        service = self.production_service()
        rules = self.settings.data_dir / "production.yar"
        rules.write_text('rule reviewed { condition: true }\n', encoding="utf-8"); rules.chmod(0o600)
        digest = hashlib.sha256(rules.read_bytes()).hexdigest()
        service.settings = replace(service.settings, scanners="clamav,yara", yara_rules=str(rules), yara_rules_sha256=digest)
        service.settings = replace(service.settings, expected_config_sha256=self.fingerprint(service))
        service = SFSSService(service.settings, self.store, [YaraScanner(str(rules))], InlineJobQueue())
        self.assertEqual(service.runtime_acceptance_problems(), [])
        rules.write_text('rule changed { condition: true }\n', encoding="utf-8")   # 受信的规则文件变了：不是重新封存能解决的
        problems = service.runtime_acceptance_problems()
        self.assertEqual([kind for kind, _ in problems], ["artifact"])
        self.assertTrue(problems[0][1])                                             # 原样的技术说明留给主机运维
        self.assertEqual(service.runtime_acceptance_errors(), [problems[0][1]])


class ConfigurationStateHttpTest(ConfigurationStateCase):
    def test_me_carries_the_state_for_platform_administrators_only(self):
        body = json.dumps({"username": "admin", "password": "admin123"}).encode()
        status, payload = self.request("POST", "/v1/auth/login", body, {"Content-Type": "application/json"})
        token = json.loads(payload)["token"]
        status, payload = self.request("GET", "/v1/me", headers={"Authorization": f"Bearer {token}"})
        state = json.loads(payload)["configuration_state"]
        self.assertEqual([state["accepted"], state["reasons"], state["changes"]], [True, [], []])   # 开发模式没有封存：总是已接受
        self.assertIn("configuration_state", json.loads(payload)["labels"])
        status, payload = self.request("GET", "/v1/me", headers={"Authorization": "Bearer a"})
        self.assertIsNone(json.loads(payload)["configuration_state"])

    def test_the_words_the_console_needs_are_all_there(self):
        words = labels.vocabulary()["configuration_state"]
        for key in ("title", "impact", "fingerprint", "scanner_policy", "secret", "artifact", "fix_by_reseal",
                    "fix_by_operator", "changes", "no_change_record", "user_message"):
            self.assertTrue(words.get(key), key)
        self.assertEqual(len(words["commands"]), 3)                                   # 停服、重新封存、启动
        actions = labels.vocabulary()["audit_actions"]
        for action in ("admin.config.update", "admin.content_types.update", "admin.storage_config.update"):
            self.assertTrue(actions.get(action), action)

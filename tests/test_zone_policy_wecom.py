"""区域/策略/企微工作流 CRUD API 测试（F6/F7/F8）。"""
import io
import json
import tempfile
import unittest
from email.message import Message
from pathlib import Path
from dataclasses import replace
from types import MethodType

from sfss.auth import LocalAuthenticator
from sfss.config import Settings
from sfss.db import Store
from sfss.jobs import InlineJobQueue
from sfss.scanners import MockScanner
from sfss.server import build_authenticator, create_runtime, make_handler
from sfss.service import SFSSService


class ZonePolicyWecomTestBase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.settings = Settings(data_dir=Path(self.temp.name), deployment_mode="combined",
                                 multipart_chunk_bytes=1024 * 1024)
        self.store = Store(self.settings.data_dir / "sfss.db")
        self.store.ensure_user("admin", True)
        self.store.ensure_user("alice")
        self.service = SFSSService(self.settings, self.store, [MockScanner()], InlineJobQueue())
        self.auth = LocalAuthenticator({"a": "alice"}, {"admin": "admin123"}, self.store)
        self.handler_type = make_handler(self.service, self.auth)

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
            handler.headers[key] = value
        if body is not None:
            handler.headers["Content-Length"] = str(len(body))
        captured = {"status": None}
        handler.send_response = MethodType(lambda this, status: captured.update(status=status), handler)
        handler.send_header = MethodType(lambda this, key, value: None, handler)
        handler.end_headers = MethodType(lambda this: None, handler)
        handler.handle_method(method)
        return captured["status"], handler.wfile.getvalue()

    def admin_headers(self):
        body = json.dumps({"username": "admin", "password": "admin123"}).encode()
        status, payload = self.request("POST", "/v1/auth/login", body, {
            "Content-Type": "application/json",
        })
        self.assertEqual(200, status)
        return {"Authorization": f"Bearer {json.loads(payload)['token']}"}

    def json_body(self, data):
        raw = json.dumps(data).encode()
        return raw, {"Content-Type": "application/json"}


class ZoneContainerCRUDTest(ZonePolicyWecomTestBase):
    def test_container_lifecycle(self):
        admin = self.admin_headers()
        body, headers = self.json_body({"name": "lab-container", "physical_interface": "eth4",
                                        "subnet": "172.30.4.0/24", "gateway_address": "172.30.4.1"})
        status, payload = self.request("POST", "/v1/admin/zone-containers", body, {**admin, **headers})
        self.assertEqual(201, status)
        self.assertEqual("lab-container", json.loads(payload)["name"])

        status, payload = self.request("GET", "/v1/admin/zone-containers", headers=admin)
        if status == 500:
            event = self.store.one("SELECT action, details FROM audit_events ORDER BY id DESC LIMIT 1")
        self.assertEqual(200, status)
        self.assertEqual(1, len(json.loads(payload)["containers"]))

        body, headers = self.json_body({"description": "实验室隔离容器"})
        status, _ = self.request("PUT", "/v1/admin/zone-containers/lab-container", body, {**admin, **headers})
        self.assertEqual(200, status)

        status, _ = self.request("DELETE", "/v1/admin/zone-containers/lab-container", headers=admin)
        self.assertEqual(204, status)

    def test_invalid_interface_rejected(self):
        admin = self.admin_headers()
        body, headers = self.json_body({"name": "bad", "physical_interface": ""})
        status, _ = self.request("POST", "/v1/admin/zone-containers", body, {**admin, **headers})
        self.assertEqual(400, status)

    def test_non_admin_rejected(self):
        body, headers = self.json_body({"name": "x", "physical_interface": "eth0"})
        status, _ = self.request("POST", "/v1/admin/zone-containers", body,
                                 {"Authorization": "Bearer a", **headers})
        self.assertEqual(403, status)


class ZoneCRUDTest(ZonePolicyWecomTestBase):
    def setUp(self):
        super().setUp()
        admin = self.admin_headers()
        body, headers = self.json_body({"name": "lab-gw", "physical_interface": "eth4",
                                        "subnet": "172.30.4.0/24"})
        status, _ = self.request("POST", "/v1/admin/zone-containers", body, {**admin, **headers})
        self.assertEqual(201, status)

    def test_zone_requires_container(self):
        admin = self.admin_headers()
        body, headers = self.json_body({"id": "lab", "display_name": "实验室", "kind": "data",
                                        "capabilities": ["inbound_upload"],
                                        "gateway_cn": "sfss-lab-gateway", "container_name": "missing"})
        status, payload = self.request("POST", "/v1/admin/managed-zones", body, {**admin, **headers})
        self.assertEqual(404, status)

    def test_zone_lifecycle_rebuilds_registry(self):
        admin = self.admin_headers()
        auth = build_authenticator(self.settings, self.store)
        # 创建
        body, headers = self.json_body({"id": "lab", "display_name": "实验室", "kind": "data",
                                        "capabilities": ["inbound_upload", "inbound_download"],
                                        "gateway_cn": "sfss-lab-gateway", "container_name": "lab-gw"})
        status, payload = self.request("POST", "/v1/admin/managed-zones", body, {**admin, **headers})
        self.assertEqual(201, status)
        # 注册表已重建
        self.assertIn("lab", self.settings.zone_registry.ids)
        self.assertIn("lab", self.settings.zone_registry.zones_with("inbound_upload"))
        entrance = {"X-SFSS-Zone": "lab", "X-SFSS-Gateway-Role": "lab"}
        token = auth.login("admin", "admin123", "lab")
        self.assertEqual("admin", auth.authenticate({**entrance, "Authorization": "Bearer " + token}).username)
        restarted = create_runtime(replace(self.settings))
        self.assertEqual(self.settings.zone_registry.ids, restarted.settings.zone_registry.ids)
        after_restart = build_authenticator(restarted.settings, restarted.store)
        self.assertTrue(after_restart.login("admin", "admin123", "lab"))

        # A rejected edit must change neither SQLite nor live permissions.
        body, headers = self.json_body({"enabled": False})
        status, _ = self.request("PUT", "/v1/admin/managed-zones/lab", body, {**admin, **headers})
        self.assertEqual(400, status)
        self.assertEqual(1, self.store.one("SELECT enabled FROM managed_zones WHERE id='lab'")["enabled"])
        self.assertIn("lab", auth.sessions.allowed_zones)

        # 列表
        status, payload = self.request("GET", "/v1/admin/managed-zones", headers=admin)
        self.assertEqual(200, status)
        zones = json.loads(payload)["zones"]
        self.assertTrue(any(z["id"] == "lab" for z in zones))

        # 更新
        body, headers = self.json_body({"display_name": "实验室区域"})
        status, _ = self.request("PUT", "/v1/admin/managed-zones/lab", body, {**admin, **headers})
        self.assertEqual(200, status)

        # 删除
        status, _ = self.request("DELETE", "/v1/admin/managed-zones/lab", headers=admin)
        self.assertEqual(204, status)
        self.assertNotIn("lab", self.settings.zone_registry.ids)
        self.assertNotIn("lab", auth.sessions.allowed_zones)

    def test_zone_delete_blocked_by_policy(self):
        admin = self.admin_headers()
        body, headers = self.json_body({"id": "lab", "display_name": "实验室", "kind": "data",
                                        "capabilities": ["inbound_upload"],
                                        "gateway_cn": "sfss-lab-gw", "container_name": "lab-gw"})
        self.request("POST", "/v1/admin/managed-zones", body, {**admin, **headers})
        body, headers = self.json_body({"source_zone": "lab", "destination_zone": "green"})
        self.request("POST", "/v1/admin/channel-policies", body, {**admin, **headers})
        status, _ = self.request("DELETE", "/v1/admin/managed-zones/lab", headers=admin)
        self.assertEqual(409, status)  # 被策略引用


class ChannelPolicyCRUDTest(ZonePolicyWecomTestBase):
    def test_policy_lifecycle(self):
        admin = self.admin_headers()
        body, headers = self.json_body({"source_zone": "green", "destination_zone": "red",
                                        "action": "allow", "required_scanners": ["clamav"],
                                        "approval_required": False, "ttl_seconds": 3600,
                                        "source_cidrs": ["10.0.0.0/8"]})
        status, payload = self.request("POST", "/v1/admin/channel-policies", body, {**admin, **headers})
        self.assertEqual(201, status)
        policy = json.loads(payload)
        self.assertEqual("allow", policy["action"])
        policy_id = policy["id"]

        status, payload = self.request("GET", "/v1/admin/channel-policies", headers=admin)
        self.assertEqual(200, status)
        self.assertEqual(1, len(json.loads(payload)["policies"]))

        body, headers = self.json_body({"enabled": False})
        status, _ = self.request("PUT", f"/v1/admin/channel-policies/{policy_id}", body, {**admin, **headers})
        self.assertEqual(200, status)

        status, _ = self.request("DELETE", f"/v1/admin/channel-policies/{policy_id}", headers=admin)
        self.assertEqual(204, status)

    def test_same_zone_rejected(self):
        admin = self.admin_headers()
        body, headers = self.json_body({"source_zone": "green", "destination_zone": "green"})
        status, _ = self.request("POST", "/v1/admin/channel-policies", body, {**admin, **headers})
        self.assertEqual(400, status)

    def test_invalid_cidr_rejected(self):
        admin = self.admin_headers()
        body, headers = self.json_body({"source_zone": "green", "destination_zone": "red",
                                        "source_cidrs": ["not-a-cidr"]})
        status, _ = self.request("POST", "/v1/admin/channel-policies", body, {**admin, **headers})
        self.assertEqual(400, status)


class WecomWorkflowCRUDTest(ZonePolicyWecomTestBase):
    def test_workflow_lifecycle(self):
        admin = self.admin_headers()
        body, headers = self.json_body({"id": "outbound-approval", "name": "外发审批流",
                                        "template_id": "Cgxxxxxx", "corp_id": "ww1234",
                                        "agent_id": "1000002"})
        status, payload = self.request("POST", "/v1/admin/wecom-workflows", body, {**admin, **headers})
        self.assertEqual(201, status)

        status, payload = self.request("GET", "/v1/admin/wecom-workflows", headers=admin)
        self.assertEqual(200, status)
        self.assertEqual(1, len(json.loads(payload)["workflows"]))

        body, headers = self.json_body({"enabled": False})
        status, _ = self.request("PUT", "/v1/admin/wecom-workflows/outbound-approval", body, {**admin, **headers})
        self.assertEqual(200, status)

        status, _ = self.request("DELETE", "/v1/admin/wecom-workflows/outbound-approval", headers=admin)
        self.assertEqual(204, status)

    def test_secret_only_stores_path(self):
        admin = self.admin_headers()
        body, headers = self.json_body({"id": "w1", "name": "test", "template_id": "T1",
                                        "secret_file": "/run/credentials/wecom.secret"})
        status, payload = self.request("POST", "/v1/admin/wecom-workflows", body, {**admin, **headers})
        self.assertEqual(201, status)
        workflow = json.loads(payload)
        self.assertEqual("/run/credentials/wecom.secret", workflow["secret_file"])
        # 凭据明文（API key/secret value）不得出现在响应中——只允许路径引用
        import re as _re
        api_response = _re.sub(r'"secret_file":\s*"[^"]*"', '', payload.decode())
        self.assertIsNone(_re.search(r'(?i)(api[_-]?key|secret[_-]?key|access[_-]?key|corp[_-]?secret)',
                                     api_response), "凭据明文出现在响应中")


if __name__ == "__main__":
    unittest.main()

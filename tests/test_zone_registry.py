"""自定义区域注册表端到端测试：加区域零代码改动的核心承诺。

用 office/lab/secops 三区清单替换 green/red/admin，验证门户、会话绑定、
方向能力、令牌签发全部由注册表驱动，而非区域名字面量。
"""
import io
import json
import tempfile
import unittest
from email.message import Message
from pathlib import Path
from types import MethodType

from sfss.auth import LocalAuthenticator
from sfss.config import Settings
from sfss.db import Store
from sfss.jobs import InlineJobQueue
from sfss.scanners import MockScanner
from sfss.server import make_handler
from sfss.service import SFSSService

ZONES_SPEC = ("office:data:inbound_upload+outbound_download,"
              "lab:data:inbound_download+outbound_upload,"
              "secops:management")


class CustomZoneRegistryTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.settings = Settings(data_dir=Path(self.temp.name), deployment_mode="bidirectional",
                                 zones_spec=ZONES_SPEC, multipart_chunk_bytes=1024 * 1024)
        self.store = Store(self.settings.data_dir / "sfss.db")
        self.store.ensure_user("alice", True)
        self.store.ensure_user("bob")  # 普通用户：管理员不可传输的对照
        self.store.execute("UPDATE users SET approver=1 WHERE username='alice'")
        self.service = SFSSService(self.settings, self.store, [MockScanner()], InlineJobQueue())
        self.auth = LocalAuthenticator({"a": "bob"}, {"alice": "pw12345678"}, self.store,
                                       allowed_zones=self.settings.zone_registry.session_ids)
        self.service.set_outbound_policy({"enabled": True, "approval_provider": "local",
                                          "allowed_classifications": ["GENERAL"],
                                          "approval_timeout_hours": 24,
                                          "download_ttl_hours": 24}, "alice")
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
        captured = {"status": None}
        handler.send_response = MethodType(lambda this, status: captured.update(status=status), handler)
        handler.send_header = MethodType(lambda this, key, value: None, handler)
        handler.end_headers = MethodType(lambda this: None, handler)
        handler.handle_method(method)
        return captured["status"], handler.wfile.getvalue()

    def test_portals_serve_for_every_registered_zone(self):
        for zone in ("office", "lab", "secops"):
            status, _ = self.request("GET", f"/{zone}")
            self.assertEqual(200, status, f"portal /{zone} must serve the console")

    def test_me_reports_the_custom_zone_catalog(self):
        status, payload = self.request("GET", "/v1/me", headers={"Authorization": "Bearer a"})
        self.assertEqual(200, status)
        zones = {zone["id"]: zone for zone in json.loads(payload)["zones"]}
        self.assertEqual({"office", "lab", "secops"}, set(zones))
        self.assertEqual(sorted(["inbound_upload", "outbound_download"]),
                         sorted(zones["office"]["capabilities"]))

    def test_upload_requires_inbound_upload_capability(self):
        body = b"design handoff"
        upload = {"Authorization": "Bearer a", "X-Filename": "design.txt",
                  "Content-Length": str(len(body))}
        status, _ = self.request("POST", "/v1/objects", body,
                                 {**upload, "X-SFSS-Zone": "office"})
        self.assertEqual(202, status)
        status, payload = self.request("POST", "/v1/objects", body,
                                       {**upload, "X-SFSS-Zone": "lab"})
        self.assertEqual(403, status, "lab lacks inbound_upload capability")

    def test_download_requires_inbound_download_capability(self):
        body = b"design handoff"
        status, payload = self.request("POST", "/v1/objects", body, {
            "Authorization": "Bearer a", "X-SFSS-Zone": "office",
            "X-Filename": "design.txt", "Content-Length": str(len(body)),
        })
        object_id = json.loads(payload)["id"]
        status, downloaded = self.request("GET", f"/v1/objects/{object_id}/download",
                                          headers={"Authorization": "Bearer a", "X-SFSS-Zone": "lab"})
        self.assertEqual(200, status)
        self.assertEqual(body, downloaded)
        status, _ = self.request("GET", f"/v1/objects/{object_id}/download",
                                 headers={"Authorization": "Bearer a", "X-SFSS-Zone": "office"})
        self.assertEqual(403, status, "office lacks inbound_download capability")

    def test_custom_zone_sessions_bind_and_reject_replay(self):
        body = json.dumps({"username": "alice", "password": "pw12345678"}).encode()
        status, payload = self.request("POST", "/v1/auth/login", body, {
            "X-SFSS-Zone": "office", "X-SFSS-Gateway-Role": "office",
            "Content-Type": "application/json", "Content-Length": str(len(body)),
        })
        self.assertEqual(200, status)
        token = json.loads(payload)["token"]
        paired = {"Authorization": f"Bearer {token}", "X-SFSS-Zone": "office",
                  "X-SFSS-Gateway-Role": "office"}
        status, _ = self.request("GET", "/v1/me", headers=paired)
        self.assertEqual(200, status)
        replayed = dict(paired)
        replayed["X-SFSS-Zone"] = "lab"; replayed["X-SFSS-Gateway-Role"] = "lab"
        status, _ = self.request("GET", "/v1/me", headers=replayed)
        self.assertEqual(401, status, "office session must not replay as lab")

    def admin_headers(self):
        body = json.dumps({"username": "alice", "password": "pw12345678"}).encode()
        status, payload = self.request("POST", "/v1/auth/login", body, {
            "Content-Type": "application/json", "Content-Length": str(len(body))})
        self.assertEqual(200, status)
        return {"Authorization": f"Bearer {json.loads(payload)['token']}"}

    def test_service_tokens_follow_custom_zone_capabilities(self):
        admin = self.admin_headers()
        body = json.dumps({"username": "svc"}).encode()
        status, _ = self.request("POST", "/v1/admin/service-identities", body, {
            **admin, "Content-Type": "application/json",
            "Content-Length": str(len(body)),
        })
        self.assertIn(status, (201, 409))
        issued = json.dumps({"label": "office-agent", "username": "svc", "zone": "office",
                             "permissions": ["inbound_upload"], "expires_hours": 24}).encode()
        status, _ = self.request("POST", "/v1/admin/service-tokens", issued, {
            **admin, "Content-Type": "application/json",
            "Content-Length": str(len(issued)),
        })
        self.assertEqual(201, status)
        for zone, permissions, expected in (("office", ["inbound_download"], 400),
                                            ("secops", ["inbound_upload"], 400),
                                            ("lab", ["outbound_upload"], 201)):
            request = json.dumps({"label": "t", "username": "svc", "zone": zone,
                                  "permissions": permissions, "expires_hours": 24}).encode()
            status, _ = self.request("POST", "/v1/admin/service-tokens", request, {
                **admin, "Content-Type": "application/json",
                "Content-Length": str(len(request)),
            })
            self.assertEqual(expected, status, f"zone={zone} permissions={permissions}")


if __name__ == "__main__":
    unittest.main()

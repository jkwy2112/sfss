"""Keycloak/OIDC SSO 单元测试：客户端协议 + 回调会话签发与区域绑定。"""
import io
import json
import tempfile
import urllib.parse
import unittest
from dataclasses import replace
from email.message import Message
from pathlib import Path
from types import MethodType

from sfss.auth import LocalAuthenticator
from sfss.auth_sso import OIDCClient, SSOError
from sfss.config import Settings
from sfss.db import Store
from sfss.jobs import InlineJobQueue
from sfss.scanners import MockScanner
from sfss.server import build_authenticator, make_handler
from sfss.service import SFSSService

ISSUER = "http://keycloak:8080/realms/sfss"
SECRET = "unit-test-secret"


class OIDCClientTest(unittest.TestCase):
    def _client(self, transport):
        secret_file = Path(self.temp.name) / "sso-secret"
        secret_file.write_text(SECRET + "\n")
        return OIDCClient(ISSUER, "sfss-web", str(secret_file), transport=transport)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.temp.cleanup()

    def test_discovery_authorization_url_pkce_and_exchange(self):
        calls = []
        def transport(method, url, body, headers):
            calls.append((method, url, body, headers))
            if url.endswith("/.well-known/openid-configuration"):
                return 200, json.dumps({
                    "authorization_endpoint": ISSUER + "/protocol/openid-connect/auth",
                    "token_endpoint": ISSUER + "/protocol/openid-connect/token",
                    "userinfo_endpoint": ISSUER + "/protocol/openid-connect/userinfo",
                }).encode()
            if url.endswith("/token"):
                return 200, json.dumps({"access_token": "at", "token_type": "Bearer"}).encode()
            raise AssertionError(url)
        client = self._client(transport)
        url = client.authorization_url("https://g/v1/auth/sso/callback", "state-1", "nonce-1", "verifier-1")
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        self.assertIn("protocol/openid-connect/auth", url)
        self.assertEqual(query["client_id"], ["sfss-web"])
        self.assertEqual(query["state"], ["state-1"])
        self.assertEqual(query["code_challenge_method"], ["S256"])
        tokens = client.exchange("code-1", "https://g/v1/auth/sso/callback", "verifier-1")
        self.assertEqual(tokens["access_token"], "at")
        method, url, body, headers = calls[-1]
        form = urllib.parse.parse_qs(body.decode())
        self.assertEqual(form["code"], ["code-1"])
        self.assertEqual(form["client_secret"], [SECRET])

    def test_userinfo_and_failures(self):
        def transport(method, url, body, headers):
            if url.endswith("/.well-known/openid-configuration"):
                return 200, json.dumps({"userinfo_endpoint": ISSUER + "/u"}).encode()
            if url.endswith("/u"):
                assert headers["Authorization"] == "Bearer at"
                return 200, json.dumps({"preferred_username": "qa-alice"}).encode()
            return 500, b""
        client = self._client(transport)
        claims = client.userinfo("at")
        self.assertEqual(claims["preferred_username"], "qa-alice")
        with self.assertRaises(SSOError):
            client.exchange("c", "r", "v")  # token 端点不存在于该伪造层


class SSORouteTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.settings = Settings(data_dir=Path(self.temp.name), deployment_mode="combined",
                                 auth_backend="oidc",
                                 sso_issuer_url=ISSUER, sso_client_id="sfss-web",
                                 sso_client_secret_file=str(Path(self.temp.name) / "sso-secret"))
        (Path(self.temp.name) / "sso-secret").write_text(SECRET + "\n")
        self.store = Store(self.settings.data_dir / "sfss.db")
        self.store.ensure_user("admin", True)
        self.service = SFSSService(self.settings, self.store, [MockScanner()], InlineJobQueue())
        from sfss.auth import PersistentSessions
        self.auth = LocalAuthenticator({}, {"admin": "admin123"}, self.store)
        # 与生产 oidc 分支一致：会话后端标记为 oidc（无本地口令守卫）
        self.auth.sessions = PersistentSessions(self.store, self.settings.session_ttl_seconds,
            self.settings.session_idle_seconds, self.settings.max_sessions_per_user, "oidc",
            allowed_zones=self.settings.zone_registry.session_ids)
        self.handler_type = make_handler(self.service, self.auth)
        # 注入伪造 OIDC HTTP 层
        self.oidc = OIDCClient(ISSUER, "sfss-web", str(Path(self.temp.name) / "sso-secret"),
                               transport=self.fake_transport)
        self.auth.sso_client = self.oidc

    def fake_transport(self, method, url, body, headers):
        if url.endswith("/.well-known/openid-configuration"):
            return 200, json.dumps({
                "authorization_endpoint": ISSUER + "/protocol/openid-connect/auth",
                "token_endpoint": ISSUER + "/protocol/openid-connect/token",
                "userinfo_endpoint": ISSUER + "/protocol/openid-connect/userinfo"}).encode()
        if url.endswith("/token"):
            self.exchange_form = urllib.parse.parse_qs(body.decode())
            return 200, json.dumps({"access_token": "at"}).encode()
        if url.endswith("/userinfo"):
            return 200, json.dumps({"preferred_username": "qa-alice"}).encode()
        raise AssertionError(url)

    def _handler(self):
        handler = object.__new__(self.handler_type)
        handler.path = ""
        handler.client_address = ("127.0.0.1", 12345)
        handler.rfile = io.BytesIO(b"")
        handler.wfile = io.BytesIO()
        handler.headers = Message()
        handler._request_id = "req-test"
        captured = {"status": None, "headers": []}
        handler.send_response = MethodType(lambda this, status: captured.update(status=status), handler)
        handler.send_header = MethodType(lambda this, key, value: captured["headers"].append((key, value)), handler)
        handler.end_headers = MethodType(lambda this: None, handler)
        return handler, captured

    def _get(self, path):
        """以绿区网关身份发起一次 GET，返回 (状态码, 响应头字典)。"""
        handler, captured = self._handler()
        for key, value in {"X-Forwarded-Proto": "https", "X-Forwarded-Host": "green-in.sfss.example.internal",
                           "X-SFSS-Zone": "green", "X-SFSS-Gateway-Role": "green"}.items():
            handler.headers[key] = value
        handler.path = path
        handler.handle_method("GET")
        return captured["status"], dict(captured["headers"])

    def test_sso_login_redirects_and_callback_issues_bound_session(self):
        handler, captured = self._handler()
        handler.headers["X-Forwarded-Proto"] = "https"
        handler.headers["X-Forwarded-Host"] = "green-in.sfss.example.internal"
        handler.headers["X-SFSS-Zone"] = "green"
        handler.headers["X-SFSS-Gateway-Role"] = "green"
        handler.path = "/v1/auth/sso/login"
        handler.send_response = MethodType(lambda this, status: captured.update(status=status), handler)
        handler.send_header = MethodType(lambda this, k, v: captured["headers"].append((k, v)), handler)
        handler.end_headers = MethodType(lambda this: None, handler)
        handler.handle_method("GET")
        location = dict(captured["headers"]).get("Location", "")
        self.assertIn("/protocol/openid-connect/auth", location)
        state = urllib.parse.parse_qs(urllib.parse.urlsplit(location).query)["state"][0]

        handler2, captured2 = self._handler()
        for k, v in handler.headers.items():
            handler2.headers[k] = v
        handler2.path = f"/v1/auth/sso/callback?code=abc&state={state}"
        handler2.send_response = MethodType(lambda this, status: captured2.update(status=status), handler2)
        handler2.send_header = MethodType(lambda this, k, v: captured2["headers"].append((k, v)), handler2)
        handler2.end_headers = MethodType(lambda this: None, handler2)
        handler2.handle_method("GET")
        for r in self.store.all("SELECT action,details FROM audit_events ORDER BY id DESC LIMIT 3"):
            print("AUDIT", r["action"], r["details"][:160])
        self.assertEqual(captured2["status"], 302)
        headers2 = dict(captured2["headers"])
        self.assertIn("__Host-sfss_session=", headers2.get("Set-Cookie", ""))
        self.assertEqual("https://green-in.sfss.example.internal/green", headers2["Location"])   # 不经网关的部署：回到按路径区分的门户页面
        row = self.store.one("SELECT zone,auth_backend FROM auth_sessions ORDER BY created_at DESC LIMIT 1")
        self.assertIsNotNone(row)
        self.assertEqual("green", row["zone"])
        self.assertEqual("oidc", row["auth_backend"])
        # qa-alice 首次 SSO 登录即开通普通用户
        self.assertIsNotNone(self.store.one("SELECT username FROM users WHERE username='qa-alice'"))
        # token 交换的 redirect_uri 与 state 登记一致
        self.assertEqual(self.exchange_form["redirect_uri"],
                         ["https://green-in.sfss.example.internal/v1/auth/sso/callback"])

    def test_sso_callback_returns_to_the_portal_root_behind_a_gateway(self):
        """带网关时页面在门户自己域名的根路径上：登录成功后回到根路径，不再回到 /green。"""
        settings = replace(self.settings, require_trusted_proxy=True, trusted_zone_proxy_cidrs="127.0.0.1/32",
                           require_forwarded_https=True)
        original, self.handler_type = self.handler_type, make_handler(
            SFSSService(settings, self.store, [MockScanner()], InlineJobQueue()), self.auth)
        headers = {"X-Forwarded-Proto": "https", "X-Forwarded-Host": "green-in.sfss.example.internal",
                   "X-SFSS-Zone": "green", "X-SFSS-Gateway-Role": "green"}
        def get(path):
            """以绿区网关身份发起一次 GET，返回状态码与响应头字典。"""
            handler, captured = self._handler()
            for key, value in headers.items():
                handler.headers[key] = value
            handler.path = path
            handler.handle_method("GET")
            return captured["status"], dict(captured["headers"])
        try:
            status, started = get("/v1/auth/sso/login")
            state = urllib.parse.parse_qs(urllib.parse.urlsplit(started["Location"]).query)["state"][0]
            status, finished = get(f"/v1/auth/sso/callback?code=abc&state={state}")
            self.assertEqual((302, "https://green-in.sfss.example.internal/"), (status, finished.get("Location")))
        finally:
            self.handler_type = original

    def test_login_page_probe_reports_availability_without_state_or_audit(self):
        """登录页每次加载都会探测 SSO 是否可用：探测不得登记待完成登录，也不得写审计。"""
        from sfss import server
        server._SSO_STATES.clear(); self.addCleanup(server._SSO_STATES.clear)
        before = self.store.one("SELECT COUNT(*) AS n FROM audit_events")["n"]
        status, headers = self._get("/v1/auth/sso/login?probe=1")
        self.assertEqual(200, status)
        self.assertNotIn("Location", headers)
        self.assertEqual({}, server._SSO_STATES)
        self.assertEqual(before, self.store.one("SELECT COUNT(*) AS n FROM audit_events")["n"])
        # 不带 probe 的访问才是真正发起 SSO：登记 state、返回授权跳转、记审计
        status, headers = self._get("/v1/auth/sso/login")
        self.assertEqual(302, status)
        self.assertIn("/protocol/openid-connect/auth", headers["Location"])
        self.assertEqual("0", headers.get("Content-Length"))     # 无正文的 302 必须自带 Content-Length: 0
        self.assertEqual(1, len(server._SSO_STATES))
        self.assertEqual(before + 1, self.store.one("SELECT COUNT(*) AS n FROM audit_events")["n"])
        # 204 按规范没有正文，也不得携带 Content-Length
        status, headers = self._get("/favicon.ico")
        self.assertEqual((204, None), (status, headers.get("Content-Length")))

    def test_pending_sso_logins_expire_and_are_bounded(self):
        """待完成的登录过期即清、总量有上限，任何未登录客户端都不能让这张表只增不减。"""
        import time
        from sfss import server
        server._SSO_STATES.clear(); self.addCleanup(server._SSO_STATES.clear)
        now = int(time.time())
        server._SSO_STATES["expired"] = {"zone": "green", "expires": now - 1}
        status, _ = self._get("/v1/auth/sso/login?probe=1")
        self.assertEqual((200, {}), (status, server._SSO_STATES))        # 过期项在下一次访问时被清除
        server._SSO_STATES.update({f"s{i}": {"zone": "green", "expires": now + 600}
                                   for i in range(server._SSO_STATES_MAX)})
        status, _ = self._get("/v1/auth/sso/login")
        self.assertEqual(302, status)                                      # 表满了淘汰最早的一项，新登录照常发起（不再对所有人 503）
        self.assertEqual(server._SSO_STATES_MAX, len(server._SSO_STATES))

    def test_callback_rejects_unknown_state(self):
        handler, captured = self._handler()
        handler.headers["X-Forwarded-Proto"] = "https"
        handler.headers["X-Forwarded-Host"] = "green-in.sfss.example.internal"
        handler.headers["X-SFSS-Zone"] = "green"
        handler.path = "/v1/auth/sso/callback?code=abc&state=bogus"
        handler.send_response = MethodType(lambda this, status: captured.update(status=status), handler)
        handler.send_header = MethodType(lambda this, k, v: captured["headers"].append((k, v)), handler)
        handler.end_headers = MethodType(lambda this: None, handler)
        handler.handle_method("GET")
        self.assertEqual(captured["status"], 400)

    def _json_request(self, method, path, payload=None, token=None, entrance="admin"):
        """以指定网关身份（admin / green / red）发起一次 JSON 请求，返回 (状态码, 解析后的 JSON 正文)。"""
        handler, captured = self._handler()                 # 来源 127.0.0.1：在管理面允许的来源网段内
        body = json.dumps(payload).encode() if payload is not None else b""
        handler.rfile = io.BytesIO(body)
        headers = {"X-Forwarded-Proto": "https", "X-Forwarded-Host": f"{entrance}-in.sfss.example.internal"}
        if entrance == "admin":
            headers["X-SFSS-Gateway-Role"] = "admin"
        else:
            headers.update({"X-SFSS-Zone": entrance, "X-SFSS-Gateway-Role": entrance})
        if payload is not None:
            headers.update({"Content-Type": "application/json", "Content-Length": str(len(body))})
        if token: headers["Authorization"] = f"Bearer {token}"
        for key, value in headers.items(): handler.headers[key] = value
        handler.path = path
        handler.handle_method(method)
        raw = handler.wfile.getvalue()
        return captured["status"], (json.loads(raw) if raw[:1] in (b"{", b"[") else raw)

    def test_login_form_is_reserved_for_the_emergency_administrator(self):
        """SSO 部署：登录框只留给持有本地口令的本机应急管理员；其余账号一律提示改用 SSO，不校验口令。"""
        self.store.ensure_user("qa-alice")                   # 经 SSO 自动创建的普通账号
        for username in ("qa-alice", "nobody-here"):
            for _ in range(7):                              # 不计入失败次数，因此不会被限流成 429
                status, payload = self._json_request("POST", "/v1/auth/login", {"username": username, "password": "anything"})
                self.assertEqual((403, "sso_required"), (status, payload["code"]), username)
        denied = self.store.one("SELECT outcome,details FROM audit_events WHERE action='session.login' "
                                "AND actor='qa-alice' ORDER BY id DESC LIMIT 1")
        self.assertEqual(("denied", True), (denied["outcome"], "sso_required" in denied["details"]))
        status, payload = self._json_request("POST", "/v1/auth/login", {"username": "admin", "password": "admin123"})
        self.assertEqual(200, status); self.assertTrue(payload["token"])
        status, me = self._json_request("GET", "/v1/me", token=payload["token"])
        self.assertEqual((200, "oidc"), (status, me["auth_backend"]))

    def test_administrator_signs_in_only_at_the_management_console(self):
        """SSO 部署：账号口令只在管理台入口受理。绿区、红区门户即使是本机管理员，也只能经 SSO 登录。"""
        for entrance in ("green", "red"):
            for _ in range(6):                              # 不计入失败次数，因此不会被限流成 429
                status, payload = self._json_request(
                    "POST", "/v1/auth/login", {"username": "admin", "password": "admin123"}, entrance=entrance)
                self.assertEqual((403, "admin_entrance_only"), (status, payload["code"]), entrance)
        denied = self.store.one("SELECT outcome,details FROM audit_events WHERE action='session.login' "
                                "AND actor='admin' ORDER BY id DESC LIMIT 1")
        self.assertEqual(("denied", True), (denied["outcome"], "admin_entrance_only" in denied["details"]))
        self.assertEqual(0, self.store.one("SELECT COUNT(*) AS n FROM auth_sessions")["n"])     # 没有签发任何会话
        status, payload = self._json_request("POST", "/v1/auth/login", {"username": "admin", "password": "admin123"})
        self.assertEqual(200, status); self.assertTrue(payload["token"])

    def test_web_console_manages_roles_but_never_local_passwords(self):
        """SSO 部署：本地账号和口令只能在主机上用 sfss-admin 管理；应急管理员不能在网页上被停用、降级或删除。"""
        status, payload = self._json_request("POST", "/v1/auth/login", {"username": "admin", "password": "admin123"})
        token = payload["token"]
        status, _ = self._json_request("POST", "/v1/admin/users", {"username": "bob", "password": "bob-passphrase-1"}, token)
        self.assertEqual(403, status)
        self.assertIsNone(self.store.one("SELECT username FROM users WHERE username='bob'"))
        # 另一位平台管理员（经 SSO 登录）也不能在网页上改动应急管理员
        self.store.ensure_user("ops-admin", global_admin=True, role="admin")
        other = self.auth.sessions.issue("ops-admin", "admin")
        for change in ({"password": "another-passphrase-1"}, {"enabled": False}, {"global_admin": False}, {"role": "user"}):
            status, _ = self._json_request("PUT", "/v1/admin/users/admin", change, other)
            self.assertEqual(403, status, change)
        status, _ = self._json_request("DELETE", "/v1/admin/users/admin", None, other)
        self.assertEqual(403, status)
        # 应急管理员自己：改口令同样只能在主机上做；停用自己命中的是既有的“当前管理员”规则
        status, _ = self._json_request("PUT", "/v1/admin/users/admin", {"password": "another-passphrase-1"}, token)
        self.assertEqual(403, status)
        status, _ = self._json_request("PUT", "/v1/admin/users/admin", {"enabled": False}, token)
        self.assertEqual(409, status)
        status, _ = self._json_request("POST", "/v1/auth/login", {"username": "admin", "password": "admin123"})
        self.assertEqual(200, status)                       # 口令、状态与角色都没有变
        # 经 SSO 创建的账号没有本地口令记录，平台管理员仍可在网页上管理它的角色与状态
        self.store.ensure_user("qa-alice")
        status, _ = self._json_request("PUT", "/v1/admin/users/qa-alice", {"role": "approver"}, token)
        self.assertEqual(200, status)
        status, _ = self._json_request("PUT", "/v1/admin/users/qa-alice", {"enabled": False}, token)
        self.assertEqual(200, status)
        status, _ = self._json_request("PUT", "/v1/admin/users/qa-alice", {"password": "alice-passphrase-1"}, token)
        self.assertEqual(403, status)
        self.assertIsNone(self.store.one("SELECT username FROM local_accounts WHERE username='qa-alice'"))

    def test_single_sign_on_accounts_can_never_become_platform_administrators(self):
        """域用户不能成为平台管理员：改角色和勾选管理员标志两条路都被拒绝；只有主机上创建的本地账号可以。"""
        status, payload = self._json_request("POST", "/v1/auth/login", {"username": "admin", "password": "admin123"})
        token = payload["token"]
        self.store.ensure_user("wangwei1")                              # 经 SSO 登录创建的普通账号
        status, _ = self._json_request("PUT", "/v1/admin/users/wangwei1", {"role": "admin"}, token)
        self.assertEqual(403, status)
        status, _ = self._json_request("PUT", "/v1/admin/users/wangwei1", {"global_admin": True}, token)
        self.assertEqual(403, status)
        self.assertFalse(self.store.is_global_admin("wangwei1"))
        status, _ = self._json_request("PUT", "/v1/admin/users/wangwei1", {"role": "auditor"}, token)
        self.assertEqual(200, status)                                   # 非管理员的角色照常分配
        self.auth.bootstrap_admins = {"qa-owner"}                       # 应答文件里明确列出的引导账号是唯一的例外
        self.store.ensure_user("qa-owner")
        status, _ = self._json_request("PUT", "/v1/admin/users/qa-owner", {"role": "admin"}, token)
        self.assertEqual(200, status)
        self.assertTrue(self.store.is_global_admin("qa-owner"))


if __name__ == "__main__":
    unittest.main()

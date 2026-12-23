"""2026-12 安全审计第一批修复的回归测试：SSO 回调、登录保护、删除审批人、角色的传输权限。

每一条都对应审计报告（~/sfss-security-audit/run-1/FINAL-REPORT.md）里一条经复核确认的发现；
撤回对应的修复时，用例应当失败。
"""
import hashlib
import io
import inspect
import json
import tempfile
import threading
import tempfile
import time
import unittest
import urllib.parse
from dataclasses import replace
from email.message import Message
from pathlib import Path
from types import MethodType
from unittest.mock import patch

from sfss import approval_workflow, notify_email
from sfss import server as server_module
from sfss.auth import AuthenticationError, LocalAuthenticator, PersistentSessions
from sfss.auth_sso import OIDCClient
from sfss.config import Settings
from sfss.db import Store
from sfss.jobs import InlineJobQueue
from sfss.scanners import MockScanner
from sfss.server import make_handler
from sfss.service import SFSSService, ServiceError
from tests import test_approval_workflow, test_http

ISSUER = "http://keycloak:8080/realms/sfss"
SECRET = "unit-test-secret"
JSON = {"Content-Type": "application/json"}
# 绿区网关交给核心的请求头
GATEWAY = {"X-Forwarded-Proto": "https", "X-Forwarded-Host": "green-in.sfss.example.internal",
           "X-SFSS-Zone": "green", "X-SFSS-Gateway-Role": "green"}
TWO_LEVELS = [{"name": "部门主管", "approvers": ["approver1", "approver2"]},
              {"name": "安全负责人", "approvers": ["approver3"]}]


def drive(handler, method, path, body=None, headers=None, rfile=None):
    """驱动一个请求处理器：返回 (状态码, 响应头字典, 响应体字节)。rfile 可以换成一个读不出东西的假流。"""
    handler.path = path
    handler.rfile = rfile or io.BytesIO(body or b"")
    handler.wfile = io.BytesIO()
    handler.headers = Message()
    for key, value in (headers or {}).items():
        handler.headers[key] = value
    captured = {"status": None, "headers": {}}
    handler.send_response = MethodType(lambda this, status: captured.update(status=status), handler)
    handler.send_header = MethodType(lambda this, key, value: captured["headers"].__setitem__(key, value), handler)
    handler.end_headers = MethodType(lambda this: None, handler)
    handler.handle_method(method)
    return captured["status"], captured["headers"], handler.wfile.getvalue()


def fresh(handler_type, address="127.0.0.1"):
    handler = object.__new__(handler_type)
    handler.client_address = (address, 12345)
    return handler


def run(handler_type, method, path, body=None, headers=None, address="127.0.0.1"):
    return drive(fresh(handler_type, address), method, path, body, headers)


class SsoCallbackTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.settings = Settings(data_dir=Path(self.temp.name), deployment_mode="combined", auth_backend="oidc",
                                 sso_issuer_url=ISSUER, sso_client_id="sfss-web",
                                 sso_client_secret_file=str(Path(self.temp.name) / "sso-secret"))
        (Path(self.temp.name) / "sso-secret").write_text(SECRET + "\n")
        self.store = Store(self.settings.data_dir / "sfss.db")
        self.store.ensure_user("admin", True)
        self.service = SFSSService(self.settings, self.store, [MockScanner()], InlineJobQueue())
        self.auth = LocalAuthenticator({}, {"admin": "admin123"}, self.store)
        # 与生产的 oidc 分支一致：会话后端标记为 oidc
        self.auth.sessions = PersistentSessions(self.store, self.settings.session_ttl_seconds,
            self.settings.session_idle_seconds, self.settings.max_sessions_per_user, "oidc",
            allowed_zones=self.settings.zone_registry.session_ids)
        self.claims = {"preferred_username": "qa-alice", "sub": "subject-alice"}
        self.token_form = {}
        self.auth.sso_client = OIDCClient(ISSUER, "sfss-web", str(Path(self.temp.name) / "sso-secret"),
                                          transport=self.transport)
        self.handler_type = make_handler(self.service, self.auth)

    def tearDown(self):
        self.temp.cleanup()

    def transport(self, method, url, body, headers):
        if url.endswith("/.well-known/openid-configuration"):
            return 200, json.dumps({
                "authorization_endpoint": ISSUER + "/protocol/openid-connect/auth",
                "token_endpoint": ISSUER + "/protocol/openid-connect/token",
                "userinfo_endpoint": ISSUER + "/protocol/openid-connect/userinfo"}).encode()
        if url.endswith("/token"):
            self.token_form = urllib.parse.parse_qs(body.decode())
            return 200, json.dumps({"access_token": "at"}).encode()
        if url.endswith("/userinfo"):
            return 200, json.dumps(self.claims).encode()
        raise AssertionError(url)

    def get(self, path, headers=None):
        status, response_headers, _ = run(self.handler_type, "GET", path, headers={**GATEWAY, **(headers or {})})
        return status, response_headers

    def signin(self, headers=None):
        """发起一次登录并完成回调，返回回调的 (状态码, 响应头)。"""
        status, started = self.get("/v1/auth/sso/login", headers)
        self.assertEqual(302, status)
        state = urllib.parse.parse_qs(urllib.parse.urlsplit(started["Location"]).query)["state"][0]
        return self.get(f"/v1/auth/sso/callback?code=abc&state={state}", headers)

    def subjects(self):
        return json.loads(self.store.get_config("sso_subjects", "{}"))

    def account(self, username):
        row = self.store.one("SELECT role, global_admin FROM users WHERE username=?", (username,))
        return (row["role"], row["global_admin"])

    def admin_token(self):
        digest = self.store.one("SELECT password_hash FROM local_accounts WHERE username='admin'")["password_hash"]
        return self.auth.sessions.issue("admin", "admin", credential_guard=digest)

    def admin(self, method, path, payload=None):
        body = json.dumps(payload).encode() if payload is not None else b""
        status, _, payload = run(self.handler_type, method, path, body, {
            "Authorization": f"Bearer {self.admin_token()}", "X-SFSS-Zone": "admin",
            "X-SFSS-Gateway-Role": "admin", **JSON, "Content-Length": str(len(body))})
        return status, (json.loads(payload) if payload else None)

    def last_denial(self):
        return json.loads(self.store.one("SELECT details FROM audit_events WHERE action='session.login' "
                                         "AND outcome='denied' ORDER BY id DESC LIMIT 1")["details"])

    def test_sso_never_signs_in_the_host_managed_administrator(self):
        """本机应急管理员只属于主机：身份服务里一个同名的账号拿不到它的会话——此前拿得到，也就是平台管理员。"""
        self.claims = {"preferred_username": "admin", "sub": "subject-admin"}
        status, headers = self.signin()
        self.assertEqual((403, None), (status, headers.get("Set-Cookie")))
        self.assertEqual(0, self.store.one("SELECT count(*) AS n FROM auth_sessions WHERE username='admin'")["n"])
        self.assertIs(True, self.last_denial()["host_managed"])
        # 应急管理员还没创建时也一样：SSO 不为这个名字抢先开一个普通账号（那会让 stack.sh admin-password 建不出它）
        self.store.execute("DELETE FROM local_accounts WHERE username='admin'")
        self.store.execute("DELETE FROM users WHERE username='admin'")
        status, _ = self.signin()
        self.assertEqual(403, status)
        self.assertIsNone(self.store.one("SELECT username FROM users WHERE username='admin'"))
        # 引导管理员名单里的名字不受影响
        self.auth.bootstrap_admins = {"admin"}
        status, _ = self.signin()
        self.assertEqual(302, status)
        self.assertEqual(("admin", 1), self.account("admin"))

    def test_an_account_stays_with_one_identity(self):
        """账号记住第一次登录的那个身份（sub）。同一个用户名在身份服务里换了一个身份，就不许登进原来那个人的
        账号；管理员核对之后重置绑定，下一次登录才记住新的身份。对应关系不计入配置指纹。"""
        self.assertIn("sso_subjects", Settings.UNSEALED_KEYS)
        status, _ = self.signin()
        self.assertEqual(302, status)
        self.assertEqual({"qa-alice": "subject-alice"}, self.subjects())
        self.assertEqual(302, self.signin()[0])                          # 同一个身份：照常登录
        self.claims = {"preferred_username": "qa-alice", "sub": "subject-alice-2"}
        status, headers = self.signin()
        self.assertEqual((403, None), (status, headers.get("Set-Cookie")))
        self.assertIs(True, self.last_denial()["identity_changed"])
        self.assertEqual(2, self.store.one("SELECT count(*) AS n FROM auth_sessions WHERE username='qa-alice'")["n"])
        status, payload = self.admin("DELETE", "/v1/admin/users/qa-alice/sso-binding")
        self.assertEqual((200, "reset"), (status, payload["binding"]))
        self.assertEqual({}, self.subjects())
        status, _ = self.signin()
        self.assertEqual(302, status)
        self.assertEqual({"qa-alice": "subject-alice-2"}, self.subjects())
        self.assertIsNotNone(self.store.one("SELECT username FROM users WHERE username='qa-alice'"))   # 账号本身没动
        self.claims = {"preferred_username": "qa-alice"}                # 身份服务不返回 sub 时不做这项比对
        self.assertEqual(302, self.signin()[0])

    def test_sso_login_starts_only_from_a_registered_callback_address(self):
        """回调地址必须是登记过的（与身份服务里登记的一致），并按登记的写法交给身份服务；登录后回到登记的门户。"""
        registered = "https://Green.Example.internal:443/v1/auth/sso/callback"
        self.service.settings = replace(self.settings, sso_redirect_uris=registered)
        at = {**GATEWAY, "X-Forwarded-Host": "green.example.internal"}       # 协议与主机不分大小写，默认端口写不写都一样
        status, started = self.get("/v1/auth/sso/login", at)
        self.assertEqual(302, status)
        self.assertEqual([registered], urllib.parse.parse_qs(urllib.parse.urlsplit(started["Location"]).query)["redirect_uri"])
        status, _ = self.get("/v1/auth/sso/login", {**GATEWAY, "X-Forwarded-Host": "evil.example.net"})
        self.assertEqual(400, status)
        self.assertIs(True, self.last_denial()["unregistered_redirect"])
        status, headers = self.signin(at)
        self.assertEqual("https://Green.Example.internal:443/green", headers.get("Location"))
        self.assertEqual([registered], self.token_form["redirect_uri"])

    def test_production_requires_registered_callback_addresses(self):
        production = replace(self.settings, environment="production",
                             sso_issuer_url="https://keycloak.example.internal/realms/sfss")
        with self.assertRaisesRegex(ValueError, "SFSS_SSO_REDIRECT_URIS"):
            production.validate()
        with self.assertRaisesRegex(ValueError, "exact portal callback"):
            replace(production, sso_redirect_uris="https://green.example.internal/*").validate()

    def test_pending_logins_are_bounded_per_source_and_never_refuse_everyone(self):
        """一个来源最多挂几个待完成的登录；表满了淘汰最早的，而不是让所有门户的 SSO 登录都被拒。"""
        server_module._SSO_STATES.clear(); self.addCleanup(server_module._SSO_STATES.clear)
        for _ in range(server_module._SSO_STATES_PER_SOURCE + 2):
            self.assertEqual(302, self.get("/v1/auth/sso/login")[0])
        mine = [entry for entry in server_module._SSO_STATES.values() if entry.get("addr") == "127.0.0.1"]
        self.assertEqual(server_module._SSO_STATES_PER_SOURCE, len(mine))
        server_module._SSO_STATES.update({f"flood{i}": {"zone": "green", "expires": int(time.time()) + 600, "addr": "10.9.9.9"}
                                          for i in range(server_module._SSO_STATES_MAX)})
        status, _ = self.get("/v1/auth/sso/login")
        self.assertEqual(302, status)
        self.assertEqual(server_module._SSO_STATES_MAX, len(server_module._SSO_STATES))
        self.assertEqual(server_module._SSO_STATES_MAX - 1,                   # 淘汰的是最早的
                         sum(1 for entry in server_module._SSO_STATES.values() if entry.get("addr") == "10.9.9.9"))

    def test_sessions_never_land_on_a_local_password_account_over_sso(self):
        """兜底：SSO 部署里，没有核对过本地口令的会话签发落不到持有本地口令的账号上。"""
        with self.assertRaises(AuthenticationError):
            self.auth.sessions.issue("admin", "admin")
        digest = self.store.one("SELECT password_hash FROM local_accounts WHERE username='admin'")["password_hash"]
        self.assertIsInstance(self.auth.sessions.issue("admin", "admin", credential_guard=digest), str)   # 登录框那条路

    def test_a_custom_role_with_every_admin_page_is_guarded_like_the_admin_role(self):
        """admin_pages 含 "*" 的自定义角色就是平台管理员：域用户不能持有它，与名字叫 admin 的角色同样被拦。"""
        self.assertEqual(302, self.signin()[0])
        self.assertEqual(201, self.admin("POST", "/v1/admin/roles", {"id": "deputy", "label": "副手", "admin_pages": ["*"]})[0])
        status, _ = self.admin("PUT", "/v1/admin/users/qa-alice", {"role": "deputy"})
        self.assertEqual(403, status)
        self.assertEqual(("user", 0), self.account("qa-alice"))
        # 角色管理接口按账号的管理员标志判定：角色还是 admin、标志已被清掉的账号改不了角色
        self.store.execute("UPDATE users SET global_admin=0 WHERE username='admin'")
        self.assertEqual(403, self.admin("GET", "/v1/admin/roles")[0])
        self.assertEqual(403, self.admin("PUT", "/v1/admin/roles/deputy", {"label": "改名"})[0])


class LoginProtectionTests(unittest.TestCase):
    request = test_http.HttpTest.request
    tearDown = test_http.HttpTest.tearDown

    def setUp(self):
        test_http.HttpTest.setUp(self)
        self.addCleanup(self.failed_logins().clear)

    def _closure(self, name):
        """登录分支的失败次数表与它的锁是 make_handler 里的闭包变量：经引用它们的 dispatch 取出来。"""
        function = self.handler_type.dispatch
        return function.__closure__[function.__code__.co_freevars.index(name)].cell_contents

    def failed_logins(self):
        return self._closure("failed_logins")

    def failed_login_lock(self):
        return self._closure("failed_login_lock")

    def login(self, username, password, address):
        body = json.dumps({"username": username, "password": password}).encode()
        return run(self.handler_type, "POST", "/v1/auth/login", body, {**JSON, "Content-Length": str(len(body))}, address)[0]

    def test_a_full_failed_login_table_does_not_lock_anyone_out(self):
        """失败次数表满了、或一个地址堆出很多键时淘汰最早的，不拒绝新的登录——包括应急管理员的应急登录。"""
        now = int(time.time())
        table, lock = self.failed_logins(), self.failed_login_lock()
        with lock:
            table.update({(f"10.{i // 256}.{i % 256}.1", f"user{i}"): [now] for i in range(10000)})
        self.assertEqual(200, self.login("admin", "admin123", "203.0.113.9"))
        with lock:
            self.assertLessEqual(len(table), 10000)
        with lock:
            table.update({("198.51.100.7", f"name{i}"): [now] for i in range(150)})
        self.assertEqual(401, self.login("charlie", "wrong-password", "198.51.100.7"))     # 口令不对是 401，不是 429
        with lock:
            self.assertLessEqual(sum(1 for key in table if key[0] == "198.51.100.7"), 100)
        for _ in range(5):                                                   # 同一个键 5 分钟内错 5 次照常限速
            self.assertEqual(401, self.login("charlie", "wrong-password", "198.51.100.8"))
        self.assertEqual(429, self.login("charlie", "wrong-password", "198.51.100.8"))

    def test_pre_authentication_bodies_are_read_under_a_short_deadline(self):
        """登录和审批回传在认证之前读请求体：只给 30 秒，读完恢复原来的超时；超时的请求以 408 结束并关闭连接。"""
        class Connection:
            def __init__(self): self.timeouts = []
            def gettimeout(self): return 3600
            def settimeout(self, value): self.timeouts.append(value)
        class Stalled:
            def read(self, length): raise TimeoutError("the client never sent the body")
        body = json.dumps({"username": "admin", "password": "admin123"}).encode()

        def login_with(rfile):
            """带一个记录超时设置的假连接发一次登录，返回 (状态码, 设置过的超时列表, 这条连接是否不再使用)。"""
            handler = fresh(self.handler_type)
            handler.connection = Connection()
            status, _, _ = drive(handler, "POST", "/v1/auth/login", body, {**JSON, "Content-Length": str(len(body))}, rfile=rfile)
            return status, handler.connection.timeouts, getattr(handler, "_force_close", False)
        # 每个请求开始时先设成 3600 秒的 I/O 上限，读认证之前的请求体时收到 30 秒，读完恢复
        self.assertEqual((200, [3600, 30, 3600], False), login_with(io.BytesIO(body)))
        self.assertEqual((408, [3600, 30, 3600], True), login_with(Stalled()))


class ApproverRetirementTests(unittest.TestCase):
    """删除审批人：流程各级与在途申请的快照里都去掉；走不到头的申请按驳回结束；不在用的账号不能审批。"""
    request = test_http.HttpTest.request
    admin_token = test_http.HttpTest.admin_token
    tearDown = test_http.HttpTest.tearDown
    admin = test_approval_workflow.ApprovalWorkflowTests.admin
    use_workflow = test_approval_workflow.ApprovalWorkflowTests.use_workflow
    configure = test_approval_workflow.ApprovalWorkflowTests.configure
    workflow_body = test_approval_workflow.ApprovalWorkflowTests.workflow_body
    submit = test_approval_workflow.ApprovalWorkflowTests.submit
    decide = test_approval_workflow.ApprovalWorkflowTests.decide
    notifications = test_approval_workflow.ApprovalWorkflowTests.notifications

    def setUp(self):
        test_http.HttpTest.setUp(self)
        for token, name in test_approval_workflow.TOKENS.items():
            self.service.store.ensure_user(name)
            self.auth.tokens[token] = name

    def administrator(self):
        return {"Authorization": f"Bearer {self.admin_token()}"}

    def snapshot(self, transfer_id):
        return json.loads(self.service.store.one("SELECT snapshot FROM approval_requests WHERE id=?", (transfer_id,))["snapshot"])

    def test_deleting_an_approver_retires_them_from_pending_requests(self):
        self.use_workflow(levels=TWO_LEVELS)
        status, transfer = self.submit(filename="shared.txt")
        self.assertEqual(202, status)
        status, _, _ = self.request("DELETE", "/v1/admin/users/approver1", headers=self.administrator())
        self.assertEqual(204, status)
        # 这一级还有别人：申请继续，快照里不再有这个人
        self.assertEqual([["approver2"], ["approver3"]], [level["approvers"] for level in self.snapshot(transfer["id"])["levels"]])
        self.assertEqual("pending_approval", self.service.get_outbound(transfer["id"])["state"])
        # 他手里还没过期的令牌不再算数：账号已经不在了
        self.assertEqual(403, self.decide(transfer["id"], "r1", True)[0])
        # 就算他经 SSO 重新登录、账号被自动重建：流程定义里没有他，待办里没有这份申请，也决定不了
        self.service.store.ensure_user("approver1", role="user")
        self.assertEqual([], approval_workflow.pending_for(self.service.store, "approver1"))
        self.assertEqual(403, self.decide(transfer["id"], "r1", True)[0])
        self.assertEqual(0, self.service.store.one("SELECT count(*) AS n FROM approval_level_approvers WHERE username='approver1'")["n"])
        self.assertIsNotNone(self.service.store.one("SELECT id FROM audit_events WHERE action='admin.user.delete' AND object_id='approver1'"))

    def test_a_request_that_can_no_longer_be_decided_is_rejected_when_its_last_approver_is_deleted(self):
        self.use_workflow(levels=[{"name": "部门主管", "approvers": ["approver1"]}, {"name": "安全负责人", "approvers": ["approver3"]}])
        status, transfer = self.submit(filename="alone.txt")
        self.assertEqual(202, status)
        status, _, _ = self.request("DELETE", "/v1/admin/users/approver3", headers=self.administrator())   # 后面那一级唯一的审批人
        self.assertEqual(204, status)
        row = self.service.get_outbound(transfer["id"])
        self.assertEqual(("approval_rejected", "admin"), (row["state"], row["approval_actor"]))
        self.assertIn("审批人账号已被删除", row["approval_comment"])
        request = approval_workflow.request(self.service.store, transfer["id"])
        self.assertEqual(("rejected", "rejected"), (request["state"], request["history"][-1]["decision"]))
        self.assertIn("rejected", {notice["kind"] for notice in self.notifications(transfer["id"])})   # 申请人收到通知
        event = self.service.store.one("SELECT outcome, details FROM audit_events WHERE action='approval.decision' AND object_id=? "
                                       "ORDER BY id DESC LIMIT 1", (transfer["id"],))
        self.assertEqual(("rejected", "approver3"), (event["outcome"], json.loads(event["details"])["retired_approver"]))

    def test_a_disabled_approver_cannot_decide_even_from_a_still_valid_position(self):
        self.use_workflow(levels=TWO_LEVELS)
        _, transfer = self.submit()
        self.service.store.execute("UPDATE users SET enabled=0 WHERE username='approver1'")
        with self.assertRaises(ServiceError) as stopped:
            self.service.decide_outbound(transfer["id"], True, "ok", "approver1")
        self.assertEqual(403, stopped.exception.status)
        self.assertEqual("pending_approval", self.service.get_outbound(transfer["id"])["state"])
        with self.assertRaises(ServiceError):                                # 账号已经不存在
            self.service.decide_outbound(transfer["id"], True, "ok", "nobody")


class RoleTransferTests(unittest.TestCase):
    """角色的传输权限由接口执行，不只靠页面。"""
    request = test_http.HttpTest.request
    admin_token = test_http.HttpTest.admin_token
    tearDown = test_http.HttpTest.tearDown
    admin = test_approval_workflow.ApprovalWorkflowTests.admin

    def setUp(self):
        test_http.HttpTest.setUp(self)

    def test_upload_and_download_routes_enforce_the_role_of_the_account(self):
        self.assertEqual(201, self.admin("POST", "/v1/admin/roles", {
            "id": "downloader", "label": "只能下载", "capabilities": ["inbound_download"], "can_transfer": True})[0])
        self.assertEqual(200, self.admin("PUT", "/v1/admin/users/charlie", {"role": "downloader"})[0])
        body = b"design handoff"
        headers = {"Authorization": "Bearer c", "X-SFSS-Zone": "green", "X-Filename": "design.txt",
                   "Content-Length": str(len(body))}
        self.assertEqual(403, self.request("POST", "/v1/objects", body, headers)[0])      # 角色的能力里没有上传
        session = json.dumps({"direction": "inbound", "filename": "a.txt", "total_size": 5}).encode()
        self.assertEqual(403, self.request("POST", "/v1/uploads", session, {
            **JSON, "Authorization": "Bearer c", "X-SFSS-Zone": "green", "Content-Length": str(len(session))})[0])
        event = self.service.store.one("SELECT details FROM audit_events WHERE action='request.denied' AND actor='charlie' "
                                       "ORDER BY id DESC LIMIT 1")
        self.assertIn("inbound_upload", json.loads(event["details"])["reason"])
        status, _, payload = self.request("POST", "/v1/objects", body, {**headers, "Authorization": "Bearer a"})
        obj = json.loads(payload)
        # 传入的文件只有上传者自己能下载：给 alice 换上“只能下载”的角色，她自己的文件还下得了
        self.assertEqual(200, self.admin("PUT", "/v1/admin/users/alice", {"role": "downloader"})[0])
        download = {"Authorization": "Bearer a", "X-SFSS-Zone": "red"}
        self.assertEqual(200, self.request("GET", f"/v1/objects/{obj['id']}/download", headers=download)[0])
        self.assertEqual(403, self.request("POST", "/v1/objects", body, {**headers, "Authorization": "Bearer a"})[0])
        self.assertEqual(200, self.admin("PUT", "/v1/admin/roles/downloader", {"capabilities": []})[0])
        self.assertEqual(403, self.request("GET", f"/v1/objects/{obj['id']}/download", headers=download)[0])
        # can_transfer 为假的角色什么都传不了；没有角色定义的账号沿用放行
        self.assertEqual(201, self.admin("POST", "/v1/admin/roles", {"id": "blind", "label": "不能传输", "can_transfer": False})[0])
        self.assertEqual(200, self.admin("PUT", "/v1/admin/users/alice", {"role": "blind"})[0])
        self.assertEqual(403, self.request("GET", f"/v1/objects/{obj['id']}/download", headers=download)[0])
        self.service.store.execute("UPDATE users SET role='legacy-role' WHERE username='alice'")
        self.assertEqual(200, self.request("GET", f"/v1/objects/{obj['id']}/download", headers=download)[0])

    def test_demotion_through_the_legacy_field_clears_the_admin_role(self):
        """用旧字段 global_admin 提升和降级时角色一起变：被降级的人不再持有 admin 角色。"""
        self.assertEqual(200, self.admin("PUT", "/v1/admin/users/charlie", {"global_admin": True})[0])
        account = lambda: tuple(self.service.store.one("SELECT role, global_admin FROM users WHERE username='charlie'").values())
        self.assertEqual(("admin", 1), account())
        self.assertEqual(200, self.admin("PUT", "/v1/admin/users/charlie", {"global_admin": False})[0])
        self.assertEqual(("user", 0), account())
        # 角色本来不是 admin 的，降级时角色不动
        self.service.store.execute("UPDATE users SET role='approver', global_admin=1 WHERE username='charlie'")
        self.assertEqual(200, self.admin("PUT", "/v1/admin/users/charlie", {"global_admin": False})[0])
        self.assertEqual(("approver", 0), account())


if __name__ == "__main__":
    unittest.main()


class NotificationRevocationTests(unittest.TestCase):
    """IM 地址或邮箱变了，已送出的决定卡片和链接作废；已停用的审批人不再收到带决定令牌的通知（2026-12 的安全审计）。"""
    request = test_http.HttpTest.request
    admin_token = test_http.HttpTest.admin_token
    restart_with = test_http.HttpTest.restart_with
    tearDown = test_http.HttpTest.tearDown
    admin = test_approval_workflow.ApprovalWorkflowTests.admin
    configure = test_approval_workflow.ApprovalWorkflowTests.configure
    workflow_body = test_approval_workflow.ApprovalWorkflowTests.workflow_body
    use_workflow = test_approval_workflow.ApprovalWorkflowTests.use_workflow
    submit = test_approval_workflow.ApprovalWorkflowTests.submit
    notifications = test_approval_workflow.ApprovalWorkflowTests.notifications

    def setUp(self):
        test_http.HttpTest.setUp(self)
        for token, name in test_approval_workflow.TOKENS.items():
            self.service.store.ensure_user(name)
            self.auth.tokens[token] = name
        self.service.store.execute("UPDATE users SET email='one@example.internal' WHERE username='approver1'")
        self.service.store.execute("UPDATE users SET email='two@example.internal' WHERE username='approver2'")

    def tokens(self, transfer_id):
        """每个收件人手里那封已送出通知上的决定令牌。"""
        return {row["recipient"]: row["token"] for row in self.notifications(transfer_id)}

    def mail(self):
        self.use_workflow(email={"notify": True, "host": "127.0.0.1", "port": 2525, "sender": "sfss@example.internal"})

    def deliver(self):
        """把排队的邮件真的发出去（发信函数换成记录器）：通知行上于是有了令牌和发送时间。"""
        with tempfile.TemporaryDirectory() as folder:
            secret = Path(folder) / "smtp-password"
            secret.write_text(notify_email.password_file("127.0.0.1", 2525, "mail-secret"))
            secret.chmod(0o600)
            self.restart_with(replace(self.service.settings, smtp_password_file=str(secret)))
            with patch.object(notify_email, "send", lambda *args: None):
                self.service.store.execute("UPDATE approval_notifications SET next_attempt_at=0")
                self.service.service_approvals(int(time.time()) + 120)

    def test_changing_an_approvers_e_mail_voids_the_links_sent_to_the_old_one(self):
        self.mail()
        _, transfer = self.submit()
        self.deliver()
        self.assertEqual({"approver1", "approver2"}, set(self.tokens(transfer["id"])))
        self.assertTrue(all(self.tokens(transfer["id"]).values()), self.tokens(transfer["id"]))
        status, _ = self.admin("PUT", "/v1/admin/users/approver1", {"email": "one@example.internal"})      # 原样保存：不作废
        self.assertEqual((200, True), (status, bool(self.tokens(transfer["id"])["approver1"])))
        status, _ = self.admin("PUT", "/v1/admin/users/approver1", {"email": "new@example.internal"})
        self.assertEqual(200, status)
        after = self.tokens(transfer["id"])
        self.assertEqual(("", True), (after["approver1"], bool(after["approver2"])))        # 发到旧邮箱的链接作废，别人的不受影响
        self.assertEqual("pending_approval", self.service.get_outbound(transfer["id"])["state"])

    def test_rebinding_an_im_address_voids_the_cards_sent_to_the_old_one(self):
        self.use_workflow(levels=TWO_LEVELS)
        _, transfer = self.submit()
        for recipient, token in (("approver1", "t" * 32), ("approver2", "u" * 32)):        # 假装卡片已经送到企业微信
            self.service.store.execute("UPDATE approval_notifications SET sent_at=1, token=?, channel='wecom' WHERE recipient=?",
                                       (token, recipient))
        self.service.store.execute("UPDATE users SET wecom_userid='old-account' WHERE username='approver1'")
        status, _ = self.admin("PUT", "/v1/admin/users/approver1", {"wecom_userid": "old-account"})       # 原样保存
        self.assertEqual((200, "t" * 32), (status, self.tokens(transfer["id"])["approver1"]))
        status, _ = self.admin("PUT", "/v1/admin/users/approver1", {"feishu_userid": "feishu-new", "notify_channel": "feishu"})
        self.assertEqual("t" * 32, self.tokens(transfer["id"])["approver1"])                              # 飞书的地址与通知方式：不动企业微信的卡片
        status, _ = self.admin("PUT", "/v1/admin/users/approver1", {"wecom_userid": "new-account"})
        self.assertEqual(200, status)
        after = self.tokens(transfer["id"])
        self.assertEqual(("", "u" * 32), (after["approver1"], after["approver2"]))
        event = self.service.store.one("SELECT details FROM audit_events WHERE action='admin.user.update' AND object_id='approver1' "
                                       "ORDER BY id DESC LIMIT 1")
        self.assertEqual(["wecom"], json.loads(event["details"])["decision_cards_revoked_for"])

    def test_a_disabled_approver_is_queued_nothing_and_gets_no_decision_token(self):
        self.mail()
        self.service.store.execute("UPDATE users SET enabled=0 WHERE username='approver2'")
        _, transfer = self.submit()
        self.assertEqual(["approver1"], [row["recipient"] for row in self.notifications(transfer["id"])])   # 停用的审批人不排队
        self.service.store.execute("UPDATE users SET enabled=0 WHERE username='approver1'")                 # 排队之后才停用
        self.deliver()
        row = self.notifications(transfer["id"])[0]
        self.assertEqual(("", "该账号已停用，通知不再发出"), (row["token"], row["error"]))


class SmallHardeningTests(unittest.TestCase):
    """第二批里的几处小项，每条对应审计里一条经复核确认的低危发现。"""
    request = test_http.HttpTest.request
    admin_token = test_http.HttpTest.admin_token
    tearDown = test_http.HttpTest.tearDown

    def setUp(self):
        test_http.HttpTest.setUp(self)

    def upload(self, body=b"design handoff", filename="design.txt"):
        status, _, payload = self.request("POST", "/v1/objects", body, {
            "Authorization": "Bearer a", "X-SFSS-Zone": "green", "X-Filename": filename, "Content-Length": str(len(body))})
        return status, (json.loads(payload) if payload else None)

    def test_a_download_is_audited_before_the_first_byte_leaves(self):
        """审计在第一个字节发出之前落盘：此前发完才记，客户端拿到数据后立刻断开连接，这次下载就没有归属于他的记录。"""
        status, obj = self.upload()
        self.assertEqual(202, status)

        def cut(this, record, source, method="GET", storage=None, on_start=None):
            on_start()
            raise ConnectionResetError("the client reset the connection after the first block")
        with patch.object(self.handler_type, "respond_download", cut):
            status, _, _ = self.request("GET", f"/v1/objects/{obj['id']}/download", headers={"Authorization": "Bearer a", "X-SFSS-Zone": "red"})
        self.assertEqual(500, status)                                           # 连接断了：请求以错误结束，记录已经在了
        event = self.service.store.one("SELECT actor, action, outcome FROM audit_events WHERE object_id=? AND action='object.download'", (obj["id"],))
        self.assertEqual(("alice", "object.download", "success"), (event["actor"], event["action"], event["outcome"]))
        # 范围不满足（416）时什么都没发，也就没有下载记录
        self.assertEqual(416, self.request("GET", f"/v1/objects/{obj['id']}/download", headers={
            "Authorization": "Bearer a", "X-SFSS-Zone": "red", "Range": "bytes=999999-"})[0])
        self.assertEqual(1, self.service.store.one("SELECT count(*) AS n FROM audit_events WHERE object_id=? AND action='object.download'", (obj["id"],))["n"])

    def test_a_file_name_ending_with_a_dot_is_refused(self):
        """Windows 会去掉结尾的圆点：“invoice.pdf.” 就成了一个没有扩展名的 PDF，按扩展名的冲突检查被绕过。"""
        from sfss import types
        self.assertEqual((False, True), (self.service._valid_filename("invoice.pdf."), self.service._valid_filename("invoice.pdf")))
        plain = types.detect_content(b"just some text\n")                 # 一份文本却叫 invoice.pdf.：按扩展名该判为冲突
        self.assertEqual((True, False), (types.extension_conflicts("invoice.pdf.", plain), types.extension_conflicts("notes.txt", plain)))
        status, _ = self.upload(body=b"plain text", filename="notes.txt.")
        self.assertEqual(400, status)

    def test_deleting_an_account_removes_its_staged_upload_parts(self):
        """账号删除时，他还没传完的分片文件随之删掉：此前只删数据库里的行，盘上的目录没有任何清理路径。"""
        chunk = int(self.service.store.get_config("multipart_chunk_bytes", str(self.service.settings.multipart_chunk_bytes)))
        session = self.service.create_upload_session("inbound", "half.bin", chunk + 10, "charlie")
        self.service.put_upload_part(session["id"], 1, io.BytesIO(b"x" * chunk), chunk, hashlib.sha256(b"x" * chunk).hexdigest(), "charlie")
        staging = self.service.upload_staging / session["id"]
        self.assertTrue(staging.is_dir(), sorted(path.name for path in self.service.upload_staging.iterdir()))
        status, _, _ = self.request("DELETE", "/v1/admin/users/charlie", headers={"Authorization": f"Bearer {self.admin_token()}"})
        self.assertEqual(204, status)
        self.assertFalse(staging.exists())

    def test_the_core_does_not_follow_a_redirect_from_the_relay(self):
        """核心 → 连接器 / 中继的客户端不跟随重定向：对端回 3xx 就当失败，不带着 mTLS 客户端证书去连它指定的地址。"""
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from urllib import error as urlerror, request as urlrequest
        from sfss import approvals
        hits = []

        class Relay(BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                if self.path == "/start":
                    self.send_response(302)
                    self.send_header("Location", "/elsewhere")
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.send_header("Content-Length", "2")
                    self.end_headers()
                    self.wfile.write(b"ok")
            def log_message(self, *args):
                pass
        relay = ThreadingHTTPServer(("127.0.0.1", 0), Relay)
        thread = threading.Thread(target=relay.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(relay.server_close)
        self.addCleanup(relay.shutdown)
        base = f"http://127.0.0.1:{relay.server_address[1]}"
        self.assertEqual(b"ok", urlrequest.build_opener().open(base + "/start", timeout=5).read())       # 默认的处理器会跟过去
        self.assertEqual(["/start", "/elsewhere"], hits)
        hits.clear()
        with self.assertRaises(urlerror.HTTPError) as stopped:
            urlrequest.build_opener(approvals._NoRedirect()).open(base + "/start", timeout=5)
        self.assertEqual((302, ["/start"]), (stopped.exception.code, hits))
        self.assertIn("_NoRedirect())", inspect.getsource(approvals.relay_opener))

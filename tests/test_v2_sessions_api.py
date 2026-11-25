"""V2 登录/登出 HTTP 适配层测试（注入 Fake 仓储，不依赖 PostgreSQL）。

覆盖 MULTI_ZONE_INGRESS_CONTRACT §2/§3：受信网关 + 身份适配器登录、
Cookie 属性、CSRF、错误统一。真实 mTLS/LDAP/PG 验收见 docs/V2_INGRESS.md。
"""
import importlib.util
import unittest

HAS_ASGI = all(importlib.util.find_spec(name) is not None
               for name in ('fastapi', 'httpx'))


@unittest.skipUnless(HAS_ASGI, 'optional FastAPI/httpx development dependencies absent')
class SessionsAPITests(unittest.TestCase):
    def setUp(self):
        from fastapi.testclient import TestClient

        from sfss.api_v2 import create_app
        from sfss.v2_ingress import LocalIdentityAdapter, header_gateway_resolver
        from sfss.v2_ingress import IngressConfig
        from sfss.zone_policy import Principal

        outer = self

        class FakeSessions:
            def __init__(self):
                self.issued = []
                self.revoked = []
                self.enabled = True

            def ensure_human_principal(self, *, external_subject, display_name):
                outer.last_subject = external_subject
                if not self.enabled:
                    from sfss.pg_sessions import SessionError
                    raise SessionError('principal is disabled')
                return f"principal-{external_subject}"

            def issue_authenticated_human(self, **kwargs):
                self.issued.append(kwargs)
                return "issued-raw-token"

            def authenticate_human(self, **kwargs):
                if kwargs['token'] != 'issued-raw-token':
                    raise ValueError('unknown token')
                if not self.enabled:
                    raise ValueError('disabled')
                return Principal(f"principal-{kwargs['token']}", 'blue')

            def revoke(self, **kwargs):
                self.revoked.append(kwargs)

        class FakeRepository:
            def list_channels(self, principal, identity):
                return []

            def create_transfer(self, **kwargs):
                raise AssertionError('not used in session tests')

        self.sessions = FakeSessions()
        self.adapter = LocalIdentityAdapter({"alice": "pw12345678"})
        resolver = header_gateway_resolver(
            IngressConfig(trusted_transport=True))
        self.client = TestClient(create_app(
            repository=FakeRepository(), sessions=self.sessions,
            resolve_gateway=resolver, auth_backend='local',
            allowed_origins=('https://portal.example.internal',),
            identity_adapter=self.adapter, cookie_secure=False))

    def gateway_headers(self):
        return {"X-SFSS-Gateway-CN": "sfss-green-gateway", "X-Forwarded-Proto": "https"}

    def test_login_issues_zone_bound_http_only_cookie(self):
        response = self.client.post("/v2/sessions",
                                    json={"username": "alice", "password": "pw12345678"},
                                    headers=self.gateway_headers())
        self.assertEqual(201, response.status_code, response.text)
        self.assertNotIn("issued-raw-token", response.text)  # 令牌明文不进响应体
        cookie = response.headers["set-cookie"].lower()
        self.assertIn("sfss_v2_session=", cookie)
        self.assertIn("httponly", cookie)
        self.assertIn("samesite=lax", cookie)
        self.assertIn("path=/", cookie)
        issued = self.sessions.issued[0]
        self.assertEqual("principal-alice", issued["principal_id"])
        self.assertEqual("sfss-green-gateway", issued["verified_certificate_identity"])
        self.assertEqual("local", issued["auth_backend"])

    def test_wrong_password_is_uniform_401_without_subject_hints(self):
        response = self.client.post("/v2/sessions",
                                    json={"username": "alice", "password": "nope"},
                                    headers=self.gateway_headers())
        self.assertEqual(401, response.status_code)
        self.assertNotIn("alice", response.text)
        self.assertEqual([], self.sessions.issued)

    def test_login_requires_trusted_gateway_identity(self):
        response = self.client.post("/v2/sessions",
                                    json={"username": "alice", "password": "pw12345678"},
                                    headers={"X-Forwarded-Proto": "https"})
        self.assertEqual(403, response.status_code)
        response = self.client.post("/v2/sessions",
                                    json={"username": "alice", "password": "pw12345678"},
                                    headers={"X-SFSS-Gateway-CN": "sfss-green-gateway"})
        self.assertEqual(403, response.status_code)  # 缺 https 断言同样拒绝

    def test_cookie_session_reaches_context_and_logout_enforces_csrf(self):
        login = self.client.post("/v2/sessions",
                                 json={"username": "alice", "password": "pw12345678"},
                                 headers=self.gateway_headers())
        self.assertEqual(201, login.status_code)
        context = self.client.get("/v2/context", headers=self.gateway_headers())
        self.assertEqual(200, context.status_code, context.text)
        # Cookie 变更类请求必须带 Origin + CSRF 头
        denied = self.client.delete("/v2/sessions", headers=self.gateway_headers())
        self.assertEqual(403, denied.status_code)
        origin = {"Origin": "https://portal.example.internal", "X-SFSS-CSRF": "1"}
        revoked = self.client.delete("/v2/sessions",
                                     headers={**self.gateway_headers(), **origin})
        self.assertEqual(200, revoked.status_code)
        revoked_kwargs = self.sessions.revoked[0]
        self.assertEqual("issued-raw-token", revoked_kwargs["token"])
        self.assertEqual("sfss-green-gateway", revoked_kwargs["verified_certificate_identity"])
        after = self.client.get("/v2/context", headers=self.gateway_headers())
        self.assertEqual(401, after.status_code)  # 登出后 Cookie 会话失效

    def test_disabled_principal_fails_closed_at_login(self):
        self.sessions.enabled = False
        response = self.client.post("/v2/sessions",
                                    json={"username": "alice", "password": "pw12345678"},
                                    headers=self.gateway_headers())
        self.assertIn(response.status_code, (401, 403))
        self.assertEqual([], self.sessions.issued)

    def test_login_without_identity_adapter_is_503(self):
        from fastapi.testclient import TestClient
        from sfss.api_v2 import create_app
        from sfss.v2_ingress import IngressConfig, header_gateway_resolver

        class Nothing:
            def list_channels(self, *a):
                return []

        client = TestClient(create_app(
            repository=Nothing(), sessions=None,
            resolve_gateway=header_gateway_resolver(IngressConfig(trusted_transport=True))))
        response = client.post("/v2/sessions",
                               json={"username": "alice", "password": "pw12345678"},
                               headers=self.gateway_headers())
        self.assertEqual(503, response.status_code)

    def test_oidc_login_requires_browser_binding_and_issues_zone_session(self):
        from fastapi.testclient import TestClient
        from sfss.api_v2 import create_app
        from sfss.v2_ingress import IngressConfig, header_gateway_resolver
        from sfss.v2_oidc import BrowserOIDC
        from test_v2_oidc import FakeKeycloak

        origin = 'https://portal.example.internal'
        oidc = BrowserOIDC(FakeKeycloak(), [origin])
        resolver = header_gateway_resolver(IngressConfig(trusted_transport=True))
        client = TestClient(create_app(repository=None, sessions=self.sessions,
                                       resolve_gateway=resolver, auth_backend='oidc',
                                       allowed_origins=[origin], browser_oidc=oidc),
                            base_url=origin, follow_redirects=False)
        headers = self.gateway_headers()
        start = client.get('/v2/sessions/sso/login', headers=headers)
        self.assertEqual(302, start.status_code)
        state = start.headers['location'].split('=', 1)[1]
        callback = f'{oidc.callback_path}?state={state}&code=code'
        client.cookies.clear()
        self.assertEqual(401, client.get(callback, headers=headers).status_code)
        client.cookies.update(start.cookies)
        wrong_gateway = {**headers, 'X-SFSS-Gateway-CN': 'sfss-red-gateway'}
        self.assertEqual(401, client.get(callback, headers=wrong_gateway).status_code)
        self.assertEqual([], self.sessions.issued)
        response = client.get(callback, headers=headers)
        self.assertEqual(303, response.status_code)
        self.assertEqual('/v2/context', response.headers['location'])
        self.assertEqual('https://id.example/realms/sfss#stable-id', self.last_subject)
        self.assertEqual('oidc', self.sessions.issued[0]['auth_backend'])
        self.assertEqual('sfss-green-gateway', self.sessions.issued[0]['verified_certificate_identity'])
        self.assertEqual(401, client.get(callback, headers=headers).status_code)


if __name__ == "__main__":
    unittest.main()

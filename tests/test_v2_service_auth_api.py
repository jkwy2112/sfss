"""V2 服务令牌 HTTP 认证路径测试（注入 Fake，不依赖 PostgreSQL）。"""
import importlib.util
import unittest

HAS_ASGI = all(importlib.util.find_spec(name) is not None
               for name in ('fastapi', 'httpx'))


@unittest.skipUnless(HAS_ASGI, 'optional FastAPI/httpx development dependencies absent')
class ServiceTokenAuthTests(unittest.TestCase):
    def setUp(self):
        from fastapi.testclient import TestClient

        from sfss.api_v2 import create_app
        from sfss.v2_ingress import IngressConfig, header_gateway_resolver
        from sfss.zone_policy import Principal

        outer = self

        class FakeServiceTokens:
            def __init__(self):
                self.calls = []
                self.principal = Principal('robot', 'office', kind='service',
                                           token_channel_ids=frozenset({'ch1'}),
                                           token_actions=frozenset({'send'}))

            def authenticate(self, **kwargs):
                outer.service_calls.append(kwargs)
                if (kwargs['token'] != 'service-raw-token'
                        or kwargs['verified_certificate_identity'] != 'cert-office-a'):
                    raise ValueError('invalid service token')
                return self.principal

        class FakeSessions:
            def authenticate_human(self, **kwargs):
                raise ValueError('human sessions unavailable in this fixture')

        class FakeRepository:
            def list_channels(self, principal, identity):
                outer.seen_principals.append((principal, identity))
                return [{'id': 'ch1', 'destination_zone_id': 'lab'}]

            def create_transfer(self, **kwargs):
                raise AssertionError('not used here')

        outer.service_calls = []
        outer.seen_principals = []
        self.service_tokens = FakeServiceTokens()
        self.client = TestClient(create_app(
            repository=FakeRepository(), sessions=FakeSessions(),
            resolve_gateway=header_gateway_resolver(IngressConfig(trusted_transport=True)),
            auth_backend='local', service_tokens=self.service_tokens))

    def gateway_headers(self, token=None):
        headers = {"X-SFSS-Gateway-CN": "cert-office-a", "X-Forwarded-Proto": "https"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def test_bearer_service_token_reaches_context_and_channels(self):
        response = self.client.get("/v2/context", headers=self.gateway_headers("service-raw-token"))
        self.assertEqual(200, response.status_code, response.text)
        body = response.json()
        self.assertEqual('service', body['principal']['kind'])
        self.assertEqual('office', body['zone_id'])
        response = self.client.get("/v2/channels", headers=self.gateway_headers("service-raw-token"))
        self.assertEqual(200, response.status_code)
        principal, identity = self.seen_principals[0]
        self.assertEqual('service', principal.kind)
        self.assertEqual({'ch1'}, set(principal.token_channel_ids))
        self.assertEqual('cert-office-a', identity)

    def test_invalid_service_token_does_not_fall_through_to_a_human_error(self):
        response = self.client.get("/v2/context", headers=self.gateway_headers("wrong-token"))
        self.assertEqual(401, response.status_code)

    def test_service_token_is_bound_to_the_gateway_zone(self):
        headers = {"X-SFSS-Gateway-CN": "cert-lab-a", "X-Forwarded-Proto": "https",
                   "Authorization": "Bearer service-raw-token"}
        response = self.client.get("/v2/context", headers=headers)
        self.assertEqual(401, response.status_code)
        # 唯一一次服务令牌尝试记录了错误的网关身份（lab）
        self.assertEqual('cert-lab-a', self.service_calls[-1]['verified_certificate_identity'])

    def test_cookie_is_never_treated_as_a_service_token(self):
        self.client.cookies.set("sfss_v2_session", "service-raw-token")
        response = self.client.get("/v2/context", headers=self.gateway_headers())
        self.assertEqual(401, response.status_code)
        self.assertEqual([], self.service_calls)

    def test_without_service_tokens_repository_bearer_stays_human_only(self):
        from fastapi.testclient import TestClient
        from sfss.api_v2 import create_app
        from sfss.v2_ingress import IngressConfig, header_gateway_resolver

        class Nothing:
            def list_channels(self, *args):
                return []

        class NoHumans:
            def authenticate_human(self, **kwargs):
                raise ValueError('no humans')

        client = TestClient(create_app(
            repository=Nothing(), sessions=NoHumans(),
            resolve_gateway=header_gateway_resolver(IngressConfig(trusted_transport=True))))
        response = client.get("/v2/context", headers=self.gateway_headers("any-token"))
        self.assertEqual(401, response.status_code)


if __name__ == "__main__":
    unittest.main()

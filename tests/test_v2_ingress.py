"""V2 生产入口适配器测试：受信解析、失败关闭、身份适配器（不依赖 ASGI/PG）。"""
import unittest
from pathlib import Path

from sfss.v2_ingress import (IDENTITY_HEADER, IngressConfig, IngressRefused,
                             LocalIdentityAdapter, LdapIdentityAdapter,
                             header_gateway_resolver, resolve_gateway_identity,
                             uri_parse, validate_ingress)


class FakeRequest:
    def __init__(self, headers=None):
        self.headers = {k.lower(): v for k, v in (headers or {}).items()}

    def header(self, name):
        return self.headers.get(name.lower(), "")


TRUSTED = IngressConfig(trusted_transport=True)


class GatewayIdentityResolutionTest(unittest.TestCase):
    def request(self, **headers):
        return FakeRequest(headers)

    def test_trusted_ingress_resolves_the_verified_cn(self):
        request = self.request(**{IDENTITY_HEADER: "sfss-green-gateway",
                                  "X-Forwarded-Proto": "https"})
        self.assertEqual("sfss-green-gateway", resolve_gateway_identity(request, TRUSTED))

    def test_untrusted_transport_is_refused_even_with_headers(self):
        request = self.request(**{IDENTITY_HEADER: "sfss-green-gateway",
                                  "X-Forwarded-Proto": "https"})
        with self.assertRaises(IngressRefused):
            resolve_gateway_identity(request, IngressConfig(trusted_transport=False))

    def test_missing_or_malformed_identity_is_refused(self):
        for value in ("", "   ", "bad cn", "cn with space", "x" * 100, "注入;drop"):
            request = self.request(**{IDENTITY_HEADER: value, "X-Forwarded-Proto": "https"})
            with self.subTest(value=value):
                with self.assertRaises(IngressRefused):
                    resolve_gateway_identity(request, TRUSTED)

    def test_missing_https_assertion_is_refused(self):
        request = self.request(**{IDENTITY_HEADER: "sfss-green-gateway"})
        with self.assertRaises(IngressRefused):
            resolve_gateway_identity(request, TRUSTED)
        request = self.request(**{IDENTITY_HEADER: "sfss-green-gateway",
                                  "X-Forwarded-Proto": "http"})
        with self.assertRaises(IngressRefused):
            resolve_gateway_identity(request, TRUSTED)

    def test_resolver_adapter_maps_refusals_to_empty_identity(self):
        resolver = header_gateway_resolver(TRUSTED)
        self.assertEqual("sfss-red-gateway",
                         resolver(self.request(**{IDENTITY_HEADER: "sfss-red-gateway",
                                                  "X-Forwarded-Proto": "https"})))
        self.assertEqual("", resolver(self.request()))  # api_v2 对空身份返回 403


class IngressPreconditionTest(unittest.TestCase):
    def test_production_requires_unix_socket_under_the_v2_run_directory(self):
        validate_ingress(Path("/run/sfss-v2/api.sock"), "production")
        for bad in (None, Path("/run/sfss-v2/nested/api.sock"), Path("/tmp/api.sock"),
                    Path("/run/sfss-v2/api.txt")):
            with self.subTest(bad=bad):
                with self.assertRaises(IngressRefused):
                    validate_ingress(bad, "production")
        with self.assertRaises(IngressRefused):
            validate_ingress(Path("/run/sfss-v2/api.sock"), "production", tcp_listener=True)

    def test_development_allows_loopback_listener(self):
        validate_ingress(None, "development", tcp_listener=True)
        validate_ingress(Path("/tmp/sfss-v2-dev.sock"), "development")


class LocalIdentityAdapterTest(unittest.TestCase):
    def setUp(self):
        self.adapter = LocalIdentityAdapter({"alice": "pw12345678"})

    def test_valid_credentials_map_to_external_subject(self):
        self.assertEqual(("alice", "alice"), self.adapter.authenticate("alice", "pw12345678"))

    def test_wrong_password_and_unknown_user_are_indistinguishable(self):
        from sfss.v2_ingress import IdentityRejected
        for username, password in (("alice", "wrong"), ("nobody", "pw12345678"),
                                   ("bad user", "pw12345678"), ("alice", "")):
            with self.subTest(username=username):
                with self.assertRaises(IdentityRejected):
                    self.adapter.authenticate(username, password)


class LdapAdapterConfigTest(unittest.TestCase):
    def test_uri_must_be_plain_ldap(self):
        with self.assertRaises(IngressRefused):
            uri_parse("ftp://directory.example")
        with self.assertRaises(IngressRefused):
            uri_parse("")
        parsed = uri_parse("ldaps://directory.example.internal:636")
        self.assertEqual("directory.example.internal", parsed.hostname)

    def test_bind_template_uses_username_only(self):
        adapter = LdapIdentityAdapter("ldaps://directory.example.internal",
                                      user_template="cn={username},ou=people,dc=example")
        self.assertEqual("cn=alice,ou=people,dc=example", adapter._bind_name("alice"))


if __name__ == "__main__":
    unittest.main()

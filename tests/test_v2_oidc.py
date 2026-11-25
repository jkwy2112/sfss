import unittest
from unittest.mock import patch
from urllib.parse import urlencode

from sfss.auth_sso import SSOError
from sfss.v2_ingress import IngressRefused
from sfss.v2_oidc import BrowserOIDC
from sfss.v2_server import build_app


class FakeKeycloak:
    issuer = "https://id.example/realms/sfss"

    def authorization_url(self, redirect_uri, state, nonce, verifier):
        self.exchange_args = ("code", redirect_uri, verifier)
        return f"{self.issuer}/auth?{urlencode({'state': state})}"

    def exchange(self, *args):
        if args != self.exchange_args:
            raise SSOError("bad exchange")
        return {"access_token": "token"}

    def userinfo(self, token):
        return {"sub": "stable-id", "preferred_username": "alice"}


class BrowserOIDCTests(unittest.TestCase):
    def setUp(self):
        self.oidc = BrowserOIDC(FakeKeycloak(), ["https://green.example", "https://red.example"])
        self.green = self.oidc.redirect_uri("green.example")

    def test_state_bound_to_browser_portal_and_gateway_then_consumed(self):
        location, binding = self.oidc.start("green", self.green)
        state = location.split("=", 1)[1]
        for gateway, redirect_uri, cookie in (
            ("green", self.green, None),
            ("red", self.green, binding),
            ("green", self.oidc.redirect_uri("red.example"), binding),
        ):
            with self.assertRaises(ValueError):
                self.oidc.finish(gateway, redirect_uri, state, cookie, "code")
        self.assertEqual(("https://id.example/realms/sfss#stable-id", "alice"),
                         self.oidc.finish("green", self.green, state, binding, "code"))
        with self.assertRaises(ValueError):
            self.oidc.finish("green", self.green, state, binding, "code")

    def test_failed_exchange_consumes_state(self):
        location, binding = self.oidc.start("green", self.green)
        state = location.split("=", 1)[1]
        with self.assertRaises(SSOError):
            self.oidc.finish("green", self.green, state, binding, "wrong-code")
        with self.assertRaises(ValueError):
            self.oidc.finish("green", self.green, state, binding, "code")

    def test_expiry_capacity_and_unknown_origin(self):
        self.oidc.capacity = 1
        with patch("sfss.v2_oidc.monotonic", return_value=100):
            location, binding = self.oidc.start("green", self.green)
            with self.assertRaises(SSOError):
                self.oidc.start("green", self.green)
        with patch("sfss.v2_oidc.monotonic", return_value=401):
            with self.assertRaises(ValueError):
                self.oidc.finish("green", self.green, location.split("=", 1)[1], binding, "code")
            self.oidc.start("green", self.green)
        with self.assertRaises(KeyError):
            self.oidc.redirect_uri("other.example")
        with self.assertRaises(ValueError):
            self.oidc.redirect_uri("green.example/elsewhere")

    def test_production_rejects_local_or_incomplete_oidc_before_database(self):
        with patch.dict("os.environ", {"SFSS_V2_AUTH_BACKEND": "local"}, clear=True):
            with self.assertRaisesRegex(IngressRefused, "requires SFSS_V2_AUTH_BACKEND=oidc"):
                build_app("unused", "production", True)
        with patch.dict("os.environ", {"SFSS_V2_AUTH_BACKEND": "oidc"}, clear=True):
            with self.assertRaisesRegex(IngressRefused, "requires an HTTPS issuer"):
                build_app("unused", "production", True)

"""Browser-bound, one-use Keycloak authorization-code flow for V2."""
import hmac
import secrets
from threading import Lock
from time import monotonic
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .auth_sso import OIDCClient, SSOError
from .config import read_private_secret


def https_origin(url):
    parts = urlsplit(url)
    if (parts.scheme != "https" or not parts.hostname or parts.username is not None
            or parts.fragment or parts.query or any(c.isspace() for c in url)):
        raise ValueError("expected HTTPS URL")
    # Accessing port also rejects malformed port numbers.
    return (parts.hostname, parts.port or 443)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class KeycloakClient(OIDCClient):
    def _read_secret(self, path):
        return read_private_secret(path, "V2 OIDC")

    def __init__(self, issuer, client_id, secret_file):
        self.origin = https_origin(issuer)
        self.opener = build_opener(ProxyHandler({}), NoRedirect())
        super().__init__(issuer, client_id, secret_file, transport=self.request)

    def request(self, method, url, body, headers):
        if https_origin(url) != self.origin:
            raise SSOError("OIDC endpoint origin differs from issuer")
        with self.opener.open(Request(url, data=body, headers=headers, method=method),
                              timeout=self.timeout) as response:
            data = response.read(1024 * 1024 + 1)
            if len(data) > 1024 * 1024:
                raise SSOError("OIDC response exceeds limit")
            return response.status, data

    def discovery(self):
        data = super().discovery()
        if (not isinstance(data, dict) or data.get("issuer") != self.issuer
                or any(https_origin(data.get(key) or "") != self.origin for key in
                       ("authorization_endpoint", "token_endpoint", "userinfo_endpoint"))):
            raise SSOError("OIDC discovery does not match configured issuer")
        return data


class BrowserOIDC:
    callback_path = "/v2/sessions/sso/callback"
    cookie_name = "__Host-sfss_v2_oidc"
    ttl = 300
    capacity = 512

    def __init__(self, client, origins):
        self.client = client
        self.origins = {}
        for origin in origins:
            key = https_origin(origin)
            if urlsplit(origin).path or key in self.origins:
                raise ValueError("OIDC portal origins must be distinct HTTPS origins without a path")
            self.origins[key] = origin
        if not self.origins:
            raise ValueError("OIDC requires at least one portal origin")
        self.pending = {}
        self.lock = Lock()

    def redirect_uri(self, host):
        if not host or any(c in host for c in "/?#\\@"):
            raise ValueError("invalid portal host")
        return self.origins[https_origin("https://" + host)] + self.callback_path

    def start(self, gateway, redirect_uri):
        state, binding, verifier = (secrets.token_urlsafe(32) for _ in range(3))
        location = self.client.authorization_url(redirect_uri, state, secrets.token_urlsafe(32), verifier)
        with self.lock:
            now = monotonic()
            self.pending = {key: row for key, row in self.pending.items() if row[0] > now}
            if len(self.pending) >= self.capacity:
                raise SSOError("too many pending SSO logins")
            self.pending[state] = (now + self.ttl, binding, gateway, redirect_uri, verifier)
        return location, binding

    def finish(self, gateway, redirect_uri, state, binding, code):
        if not state or not binding or not code or len(state) != 43 or len(binding) != 43 or not binding.isascii():
            raise ValueError("invalid SSO callback")
        with self.lock:
            row = self.pending.get(state)
            if (row is None or row[0] <= monotonic() or not hmac.compare_digest(row[1], binding)
                    or row[2:4] != (gateway, redirect_uri)):
                raise ValueError("invalid or expired SSO state")
            del self.pending[state]
        tokens = self.client.exchange(code, redirect_uri, row[4])
        claims = self.client.userinfo(tokens["access_token"])
        subject = claims.get("sub")
        username = claims.get("preferred_username")
        if (not isinstance(subject, str) or not 1 <= len(subject) <= 255
                or not isinstance(username, str) or not 1 <= len(username) <= 128
                or not subject.isprintable() or not username.isprintable()):
            raise SSOError("invalid identity claims")
        return f"{self.client.issuer}#{subject}", username

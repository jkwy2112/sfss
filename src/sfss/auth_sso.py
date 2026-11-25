"""Keycloak/OIDC SSO 客户端：授权码流程 + PKCE。

仅使用标准库（urllib）；client secret 从受控文件读取，不经任何 API/前端回显。
测试可通过 transport 注入伪造 HTTP 层。
"""
import base64
import hashlib
import json
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Dict


class SSOError(Exception):
    """SSO 流程错误（映射为 401/503，消息不含敏感信息）。"""


class OIDCClient:
    def _read_secret(self, path):
        return Path(path).read_text(encoding="utf-8").strip() if path else ""

    def __init__(self, issuer_url: str, client_id: str, client_secret_file: str,
                 timeout: float = 10.0, transport=None):
        self.issuer = issuer_url.rstrip("/")
        self.client_id = client_id
        secret = self._read_secret(client_secret_file)
        if not secret:
            raise SSOError("SSO client secret must come from a controlled file")
        self.client_secret = secret
        self.timeout = timeout
        self._transport = transport  # 测试注入：http(method, url, body, headers) -> (status, bytes)
        self._discovery = None

    def _http(self, method: str, url: str, body=None, headers=None):
        if self._transport is not None:
            return self._transport(method, url, body, headers or {})
        request = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            return response.status, response.read()

    def discovery(self) -> Dict:
        if self._discovery is None:
            status, body = self._http("GET", f"{self.issuer}/.well-known/openid-configuration")
            if status != 200:
                raise SSOError(f"OIDC discovery failed: HTTP {status}")
            try:
                self._discovery = json.loads(body)
            except ValueError as exc:
                raise SSOError("OIDC discovery returned invalid JSON") from exc
        return self._discovery

    def _pkce(self, verifier: str) -> str:
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")

    def authorization_url(self, redirect_uri: str, state: str, nonce: str, verifier: str) -> str:
        discovery = self.discovery()
        endpoint = discovery.get("authorization_endpoint") or f"{self.issuer}/protocol/openid-connect/auth"
        query = urllib.parse.urlencode({
            "client_id": self.client_id,
            "response_type": "code",
            "scope": "openid",
            "redirect_uri": redirect_uri,
            "state": state,
            "nonce": nonce,
            "code_challenge": self._pkce(verifier),
            "code_challenge_method": "S256",
        })
        return f"{endpoint}?{query}"

    def exchange(self, code: str, redirect_uri: str, verifier: str) -> Dict:
        discovery = self.discovery()
        endpoint = discovery.get("token_endpoint") or f"{self.issuer}/protocol/openid-connect/token"
        form = urllib.parse.urlencode({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "code_verifier": verifier,
        }).encode()
        status, body = self._http("POST", endpoint, form,
                                  {"Content-Type": "application/x-www-form-urlencoded"})
        if status != 200:
            raise SSOError(f"SSO token exchange failed: HTTP {status}")
        try:
            tokens = json.loads(body)
        except ValueError as exc:
            raise SSOError("SSO token endpoint returned invalid JSON") from exc
        if not tokens.get("access_token"):
            raise SSOError("SSO token exchange returned no access token")
        return tokens

    def userinfo(self, access_token: str) -> Dict:
        discovery = self.discovery()
        endpoint = discovery.get("userinfo_endpoint") or f"{self.issuer}/protocol/openid-connect/userinfo"
        status, body = self._http("GET", endpoint, None, {"Authorization": f"Bearer {access_token}"})
        if status != 200:
            raise SSOError(f"SSO userinfo failed: HTTP {status}")
        try:
            claims = json.loads(body)
        except ValueError as exc:
            raise SSOError("SSO userinfo returned invalid JSON") from exc
        if not claims.get("preferred_username"):
            raise SSOError("SSO userinfo has no preferred_username claim")
        return claims

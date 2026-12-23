"""Approval providers and the internal WeCom relay protocol.

The blue SFSS core never talks to the public WeCom API and never stores a
CorpSecret.  A separately deployed relay translates this small signed protocol
to the enterprise-approved WeCom API and callback implementation.
"""
import hashlib
import hmac
import json
import secrets
import ssl
import time
from pathlib import Path
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener


def relay_signature(key: str, timestamp: str, nonce: str, body: bytes) -> str:
    message = timestamp.encode() + b"\n" + nonce.encode() + b"\n" + body
    return hmac.new(key.encode(), message, hashlib.sha256).hexdigest()


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def relay_opener(settings):
    """到审批中继 / 连接器的 HTTPS 客户端：校验服务端证书、出示客户端证书，不使用环境里的代理设置。

    不跟随重定向：此前保留着 urllib 默认的重定向处理器，连接器（或冒充它的中间人）回一个 3xx，核心就会带着
    mTLS 客户端证书去连它指定的任何地址（2026-12 的安全审计）。现在 3xx 与其它非 2xx 一样当作失败。
    """
    context = ssl.create_default_context(cafile=settings.approval_relay_ca_file)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(settings.approval_relay_client_cert, settings.approval_relay_client_key)
    return build_opener(ProxyHandler({}), HTTPSHandler(context=context), _NoRedirect())


def relay_post(settings, body: bytes, headers: dict) -> bytes:
    """经 mTLS 把一段字节 POST 到审批中继；非 2xx 一律抛出（旧的企业微信中继协议不需要对端的拒绝原因）。"""
    opener = relay_opener(settings)
    request = Request(settings.approval_relay_url, data=body, headers=headers, method="POST")
    with opener.open(request, timeout=settings.approval_relay_timeout_seconds) as response:
        if response.status not in {200, 201}: raise RuntimeError("approval relay rejected request")
        return response.read(64 * 1024 + 1)


class ApprovalProvider:
    name = "approval"

    def create(self, transfer: dict) -> str:
        raise NotImplementedError


class LocalApprovalProvider(ApprovalProvider):
    name = "local"

    def create(self, transfer: dict) -> str:
        return f"local-{transfer['id']}"


class WeComApprovalProvider(ApprovalProvider):
    """Submit a normalized request to an internal mTLS approval relay."""
    name = "wecom"

    def __init__(self, settings, transport=None):
        self.settings = settings
        self.transport = transport or self._post

    def create(self, transfer: dict) -> str:
        errors = self.settings.approval_relay_errors()
        if errors: raise RuntimeError("approval relay is not safely configured: " + "; ".join(errors))
        body = json.dumps({
            "transfer_id": transfer["id"],
            "uploader": transfer["uploader"], "filename": transfer["filename"],
            "size": transfer["size"], "sha256": transfer["sha256"],
            "media_type": transfer["media_type"], "classification": transfer["classification"],
            "purpose": transfer.get("purpose") or "",
        }, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        timestamp = str(int(time.time())); nonce = secrets.token_urlsafe(18)
        headers = {
            "Content-Type":"application/json", "Content-Length":str(len(body)),
            "X-SFSS-Approval-Timestamp":timestamp, "X-SFSS-Approval-Nonce":nonce,
            "X-SFSS-Approval-Signature":relay_signature(
                self.settings.approval_relay_submit_hmac_key, timestamp, nonce, body),
        }
        raw = self.transport(body, headers)
        if len(raw) > 64 * 1024: raise RuntimeError("approval relay response is too large")
        try: response = json.loads(raw)
        except Exception as exc: raise RuntimeError("approval relay returned invalid JSON") from exc
        approval_id = str(response.get("approval_id", "")).strip()
        if (not 1 <= len(approval_id) <= 128 or
                any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-" for ch in approval_id)):
            raise RuntimeError("approval relay returned an invalid approval id")
        return approval_id

    def _post(self, body: bytes, headers: dict) -> bytes:
        return relay_post(self.settings, body, headers)

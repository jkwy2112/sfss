"""把决定与绑定码回传给核心：mTLS + 回传密钥签名，经管理面网关到达核心的连接器回传路径。"""
from __future__ import annotations

import json
import ssl
from pathlib import Path
from typing import Dict, Optional, Tuple
import re
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener

from . import protocol

LOOPBACK = re.compile(r"http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]{1,5})?(/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)?")


class CoreClient:
    def __init__(self, callback_url: str, ca_file: str, client_cert: Optional[str], client_key: Optional[str],
                 callback_key: str, *, timeout: float = 8.0, transport=None, allow_insecure: bool = False):
        if not callback_url.startswith("https://") and not (
                allow_insecure and callback_url.startswith("http://") and LOOPBACK.fullmatch(callback_url)):
            raise ValueError("the core callback URL must be HTTPS")
        plain = callback_url.startswith("http://")
        if not Path(ca_file).is_file():
            raise ValueError(f"core CA file is unavailable: {ca_file}")
        if bool(client_cert) != bool(client_key):
            raise ValueError("the core client certificate and key go together")
        for label, path in (("client certificate", client_cert), ("client key", client_key)):
            if path and not Path(path).is_file():
                raise ValueError(f"core {label} file is unavailable: {path}")
        if len(callback_key) < 32:
            raise ValueError("the callback HMAC key must contain at least 32 characters")
        self.callback_url, self.timeout, self.callback_key = callback_url, timeout, callback_key
        self.transport = transport or self._post
        context = ssl.create_default_context(cafile=ca_file)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        if client_cert:                         # 管理面网关要求客户端证书时才配置；回传的信任主要靠签名与来源网段
            context.load_cert_chain(client_cert, client_key)
        # 仅限本机开发（allow_insecure）且地址是回环时才允许明文 HTTP；其余一律经 TLS 并出示客户端证书
        self._opener = (build_opener(ProxyHandler({})) if plain and allow_insecure
                        else build_opener(ProxyHandler({}), HTTPSHandler(context=context)))

    def post(self, event: Dict, *, now: Optional[int] = None, nonce: Optional[str] = None) -> Tuple[int, Optional[Dict]]:
        """回传一个事件。返回 (状态码, 解析出的 JSON 或 None)；网络错误与超时原样抛出，由调用方重试。

        传输层返回 (状态码, 响应体)：4xx / 5xx 也带着状态码回来——核心在响应体里写明了原因，要原样带给审批人。
        """
        body = protocol.canonical(event)
        status, raw = self.transport(body, protocol.signed_headers(self.callback_key, body, now=now, nonce=nonce))
        try:
            return int(status), (json.loads(raw) if raw else None)
        except ValueError:
            return int(status), None

    def _post(self, body: bytes, headers: Dict[str, str]) -> Tuple[int, bytes]:
        request = Request(self.callback_url, data=body, headers=headers, method="POST")
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                return response.status, response.read(256 * 1024 + 1)
        except Exception as exc:
            status = getattr(exc, "code", None)
            if status is None:                               # 连接失败、超时、证书不对：没有状态码，交给调用方重试
                raise
            return int(status), (exc.read(64 * 1024) if hasattr(exc, "read") else b"")

"""连接器的两个监听：内部接口（核心来登记通知）与公开的处理页（审批人的浏览器）。

内部接口只给核心用：mTLS（只接受由中继 CA 签发的客户端证书）+ 提交密钥签名 + 随机串防重放，只有
POST /v1/notifications 一个入口。公开的处理页只有 /a/<令牌> 与一份样式表，没有任何脚本。
两者分开监听：内部接口绑在内网地址，处理页绑在出网地址；配错地址时，内部接口因为 mTLS 也不会裸露。
"""
from __future__ import annotations

import collections
import json
import re
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Optional
from urllib.parse import parse_qs, urlsplit

from . import page, protocol
from .protocol import ProtocolError

MAX_FORM_BYTES = 8 * 1024
IO_TIMEOUT = 30                        # 握手、请求头、请求体：每一步最多等这么久（秒）
MAX_CONNECTIONS = 48                   # 每个监听同时处理的连接数上限（容器的 pids 上限是 128，两个监听共用）
TOKEN_PATH = re.compile(r"/a/([A-Za-z0-9_-]{16,128})")
PUBLIC_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY", "Permissions-Policy": "none",
}
STATUS_TEXT = {200: "OK", 400: "Bad Request", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed",
               409: "Conflict", 413: "Payload Too Large", 422: "Unprocessable Entity", 429: "Too Many Requests",
               500: "Internal Server Error"}


class _Handler(BaseHTTPRequestHandler):
    server_version = "sfss-approval-connector"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = IO_TIMEOUT                      # StreamRequestHandler 在 setup() 里把它设成套接字的超时：请求头、请求体都受限

    def log_message(self, fmt, *args):        # 不记录路径：处理页的路径里就是一次性令牌
        pass

    def setup(self):
        """每条连接的 TLS 握手在这里做，带时限。

        此前监听套接字被包成服务端 TLS 套接字，握手在 accept() 里同步进行：那是在 serve_forever 的线程里，既没有
        时限、也不分连接——一个只建立 TCP 连接、不发 ClientHello 的客户端就能卡住整个监听，审批人的处理页和核心的
        登记一起停住，而健康检查只看心跳文件，发现不了（2026-12 的安全审计）。现在 accept 只返回连接，握手在各自的
        连接线程里进行，超时或失败就关掉这条连接。
        """
        super().setup()
        connection = self.connection
        if isinstance(connection, ssl.SSLSocket) and not connection.do_handshake_on_connect:
            try:
                connection.do_handshake()
            except (ssl.SSLError, OSError) as exc:          # 超时、对端一直不发握手、证书不对
                logger = getattr(self.server, "logger", None)
                if logger:
                    logger(f"handshake with {self.client_address[0]} failed: {type(exc).__name__}")
                self.handshake_failed = True

    def handle(self):
        if getattr(self, "handshake_failed", False):
            return                             # 握手没完成：不读请求、不回任何内容
        super().handle()

    def _respond(self, status: int, body: bytes, content_type: str, extra=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        for name, value in {**(extra or {}), **getattr(self.server, "extra_headers", {})}.items():
            self.send_header(name, value)
        self.end_headers()
        self.close_connection = True
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, status: int, payload) -> None:
        self._respond(status, json.dumps(payload, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _body(self, limit: int) -> Optional[bytes]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._json(400, {"error": "invalid Content-Length"}); return None
        if length < 0:
            self._json(400, {"error": "invalid Content-Length"}); return None
        if length > limit:
            self._json(413, {"error": "request body is too large"}); return None
        return self.rfile.read(length) if length else b""


class InternalHandler(_Handler):
    """核心 → 连接器。"""

    def do_POST(self):
        if self.path != "/v1/notifications":
            self._json(404, {"error": "not found"}); return
        body = self._body(protocol.MAX_BODY)
        if body is None:
            return
        try:
            self._json(200, self.server.connector.register(body, self.headers.get))
        except ProtocolError as exc:
            self._json(exc.status, {"error": exc.message})
        except Exception as exc:
            self.server.logger(f"internal error: {type(exc).__name__}: {exc}")
            self._json(500, {"error": "internal error"})

    def do_GET(self):
        if self.path != "/healthz":
            self._json(404, {"error": "not found"}); return
        self._json(200, {"status": "ok", **self.server.health()})


class PublicHandler(_Handler):
    """审批人的浏览器 → 处理页。"""

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/static/approval.css":
            self._respond(200, page.STYLE.encode("utf-8"), "text/css; charset=utf-8"); return
        found = TOKEN_PATH.fullmatch(path)
        if not found:
            self._respond(404, page.result_page("invalid", "页面不存在。"), "text/html; charset=utf-8"); return
        state, message = self.server.connector.page_result(found.group(1))
        if state == "open":
            notice = self.server.connector.notice(found.group(1))
            self._respond(200, page.decision_page(notice), "text/html; charset=utf-8"); return
        self._respond(200, page.result_page(state, message), "text/html; charset=utf-8")

    def do_POST(self):
        found = TOKEN_PATH.fullmatch(urlsplit(self.path).path)
        if not found:
            self._respond(404, page.result_page("invalid", "页面不存在。"), "text/html; charset=utf-8"); return
        if not self.server.allow(self.client_address[0]):
            self._respond(429, page.result_page("refused", "操作太频繁，请稍后再试。"), "text/html; charset=utf-8"); return
        if "application/x-www-form-urlencoded" not in (self.headers.get("Content-Type") or ""):
            self._respond(400, page.result_page("refused", "请求格式不对。"), "text/html; charset=utf-8"); return
        body = self._body(MAX_FORM_BYTES)
        if body is None:
            return
        try:
            fields = parse_qs(body.decode("utf-8"), keep_blank_values=True, strict_parsing=True, max_num_fields=4,
                              errors="strict")
        except (ValueError, UnicodeDecodeError):
            self._respond(400, page.result_page("refused", "请求格式不对。"), "text/html; charset=utf-8"); return
        decision = fields.get("decision", [""])[0]
        comment = fields.get("comment", [""])[0]
        state, message = self.server.connector.page_decision(found.group(1), decision, comment)
        self._respond(200, page.result_page(state, message), "text/html; charset=utf-8")


class RateLimit:
    """处理页上每个来源地址每分钟最多提交这么多次（令牌本身是 192 位随机数，这只是防刷）。"""

    def __init__(self, limit: int = 30, per_seconds: int = 60, clock=time.monotonic):
        self.limit, self.per_seconds, self.clock = limit, per_seconds, clock
        self._hits = {}
        self._lock = threading.Lock()

    def allow(self, address: str) -> bool:
        with self._lock:
            now = self.clock()
            hits = self._hits.setdefault(address, collections.deque())
            while hits and hits[0] <= now - self.per_seconds:
                hits.popleft()
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            if len(self._hits) > 10000:                            # 表太大时整体清掉重来：宁可放过，不可被撑爆
                self._hits.clear()
            return True


def _tls_context(cert: str, key: str, client_ca: Optional[str]) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    if client_ca:
        context.verify_mode = ssl.CERT_REQUIRED                 # 内部接口：只接受由这把 CA 签发的客户端证书
        context.load_verify_locations(client_ca)
    return context


class _Server(ThreadingHTTPServer):
    """同时处理的连接有上限：超出的连接立即关闭，不让一个来源用空闲连接占满全部线程（每条连接一个线程）。"""
    daemon_threads = True
    max_connections = MAX_CONNECTIONS

    def __init__(self, address, handler):
        self._slots = threading.BoundedSemaphore(self.max_connections)
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)    # 名额满了：不发任何内容，直接关
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def listen(host: str, port: int, handler, *, cert: Optional[str] = None, key: Optional[str] = None,
           client_ca: Optional[str] = None, **attributes) -> ThreadingHTTPServer:
    httpd = _Server((host, port), handler)
    httpd.daemon_threads = True
    if cert:
        # 握手不在 accept 里做（见 _Handler.setup）
        httpd.socket = _tls_context(cert, key, client_ca).wrap_socket(httpd.socket, server_side=True,
                                                                      do_handshake_on_connect=False)
    for name, value in attributes.items():
        setattr(httpd, name, value)
    return httpd


def serve(httpd: ThreadingHTTPServer, logger: Callable[[str], None], name: str) -> threading.Thread:
    def run():
        try:
            httpd.serve_forever(poll_interval=0.5)
        except Exception as exc:                                   # 端口被占用、证书不对：记下来，主线程会发现线程已退出
            logger(f"{name} listener stopped: {type(exc).__name__}: {exc}")
    thread = threading.Thread(target=run, name=name, daemon=True)
    thread.start()
    return thread

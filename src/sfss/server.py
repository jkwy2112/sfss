import argparse
import csv
import io
import ipaddress
import hashlib
import hmac
import json
import mimetypes
import os
import signal
import stat
import platform
import socketserver
import socket
from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, quote, unquote, urlparse
import secrets
import uuid
import threading
import time

from .auth import (AuthenticationError, PersistentSessions, LocalAuthenticator, ServiceTokens,
                   human_session_zone, local_credentials, local_tokens, valid_username)
from .auth_sso import OIDCClient, SSOError
from .types import (SIGNATURES as BUILTIN_SIGN_LIST, CustomTypeError, parse_custom_types)
from .approvals import relay_signature
from .roles import (can_approve as _role_can_approve, can_transfer as _role_can_transfer,
                     create_role, delete_role, get_all_roles, get_role,
                     has_capability as _role_has_capability, has_page as _role_has_page,
                     is_admin as _role_is_admin, update_role)
from .zone_manager import (ManagerError,
                           create_container, create_policy, create_wecom_workflow,
                           create_zone, delete_container, delete_policy,
                           delete_wecom_workflow, delete_zone,
                           list_containers, list_policies, list_wecom_workflows,
                           zone_inventory, rebuild_registry,
                           update_container, update_policy,
                           update_wecom_workflow, update_zone)
from .config import Settings, trusted_artifact_sha256
from .db import Store
from .jobs import SQLiteJobQueue
from .operations import EMERGENCY_ADMIN, OperationError, acquire_runtime_lock
from .pagination import CursorError, decode_cursor, encode_cursor
from .scanners import build_scanners
from .scanner_policy import required_scanner_errors
from .service import SFSSService, ServiceError
from . import __version__
from . import labels
from . import approval_workflow
from . import sensitive
from . import structure


class BoundedThreadingMixIn(socketserver.ThreadingMixIn):
    """Reject excess accepted connections before allocating another thread."""
    daemon_threads = True

    def __init__(self, *args, max_request_workers=128, **kwargs):
        self.max_request_workers = max_request_workers
        self._request_slots = threading.BoundedSemaphore(max_request_workers)
        self.rejected_connections = 0
        self._rejected_connections_lock = threading.Lock()
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self._request_slots.acquire(blocking=False):
            with self._rejected_connections_lock:
                self.rejected_connections += 1
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._request_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._request_slots.release()


class ThreadingUnixHTTPServer(BoundedThreadingMixIn, socketserver.UnixStreamServer):
    sfss_unix_socket = True

    def server_bind(self):
        super().server_bind()
        os.chmod(self.server_address, 0o660)
        metadata = os.lstat(self.server_address)
        self._socket_identity = (metadata.st_dev, metadata.st_ino)

    def server_close(self):
        super().server_close()
        try:
            metadata = os.lstat(self.server_address)
            if (stat.S_ISSOCK(metadata.st_mode) and
                    (metadata.st_dev, metadata.st_ino) == getattr(self, "_socket_identity", None)):
                os.unlink(self.server_address)
        except FileNotFoundError:
            pass


class BoundedThreadingHTTPServer(BoundedThreadingMixIn, HTTPServer):
    pass


def prepare_unix_socket(path: Path):
    if not path.is_absolute(): raise ValueError("SFSS Unix socket path must be absolute")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    if os.path.lexists(path):
        metadata = os.lstat(path)
        if not stat.S_ISSOCK(metadata.st_mode):
            raise ValueError("refusing to replace a non-socket Unix listener path")
        os.unlink(path)


def json_bytes(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True).encode("utf-8")


def ip_in_cidrs(address: str, configured: str) -> bool:
    try: parsed = ipaddress.ip_address(address)
    except ValueError: return False
    for value in configured.split(","):
        value = value.strip()
        if not value: continue
        try: network = ipaddress.ip_network(value, strict=False)
        except ValueError: continue
        if parsed.version == network.version and parsed in network: return True
    return False


def _same_redirect_uri(registered: str, candidate: str) -> bool:
    """回调地址的比较：协议与主机不分大小写，默认端口 443 写不写都算一样，路径必须完全相同。"""
    def key(value):
        parts = urlparse(value)
        return (parts.scheme.lower(), (parts.hostname or "").lower(), parts.port or 443, parts.path)
    try:
        return key(registered) == key(candidate)
    except ValueError:
        return False


_SSO_STATES = {}
# 待完成的 SSO 登录（已发出授权请求、尚未回调）的上限。每次发起登记一项，回调或过期时移除；
# 没有上限的话，任何未登录的客户端都能让这张表只增不减。到了上限淘汰最早的一项，而不是拒绝新发起的
# 登录：此前表满就对所有人返回 503，一个未登录的客户端发 4096 次请求就能让所有门户的 SSO 登录被拒
# 10 分钟，并且可以续（2026-12 的安全审计）。每个来源地址同时最多挂几项，同样淘汰自己最早的。
_SSO_STATES_MAX = 4096
_SSO_STATES_PER_SOURCE = 5
_SSO_STATES_LOCK = threading.Lock()
# SSO 账号与身份服务里那一个身份（sub 声明）的对应关系，存 system_config（不计入配置指纹）。
# 用户名在身份服务里可以被改派给另一个人：同一个名字换了一个 sub，就不许登进原来那个人的账号。
_SSO_SUBJECTS_KEY = "sso_subjects"
_SSO_SUBJECTS_LOCK = threading.Lock()


def public_object(obj):
    return {key: obj[key] for key in (
        "id", "uploader", "filename", "size", "sha256", "media_type",
        "type_known", "type_conflict", "state", "created_at", "updated_at", "expires_at",
        "scan_detail", "cancel_requested",
    )}


def public_outbound(obj):
    keys = ("id", "uploader", "filename", "size", "sha256", "media_type",
            "type_known", "type_conflict", "classification", "state", "scan_detail",
            "approval_provider", "approval_id", "approval_actor", "approval_comment", "created_at",
            "updated_at", "approval_expires_at", "download_expires_at", "purpose", "cancel_requested")
    return {key: obj.get(key) for key in keys}


# 审批回传的入口：都只经管理面网关到达核心。第一条是旧的企业微信中继协议（wecom 提供者）；带 version=2 的
# 事件走审批连接器协议（企业微信 / 飞书卡片与处理页上的决定、IM 账号绑定），两条路径共用同一套签名校验。
APPROVAL_CALLBACK_PATHS = (["v1", "integrations", "wecom", "callback"],
                           ["v1", "integrations", "approval-connector", "callback"])


def outbound_view(service, obj):
    """外发申请的对外视图。平台内审批的申请附带审批进度、完整历史和重新提交的关联（文件路径不外露）。"""
    view = public_outbound(obj)
    if obj.get("approval_provider") == approval_workflow.PROVIDER:
        view["approval"] = service.approval_view(obj["id"])
        view["links"] = approval_workflow.links(service.store, obj["id"])
        view["resubmittable"] = obj["state"] == "approval_rejected" and bool(obj.get("storage_path"))
    return view


def public_upload(session):
    return {key: session.get(key) for key in (
        "id", "actor", "direction", "filename", "total_size", "chunk_size",
        "expected_sha256", "purpose", "state", "object_id", "created_at", "updated_at", "expires_at",
        "parts", "received_bytes", "part_count",
    )}


def public_service_token(record):
    return {"id":record["id"], "label":record["label"], "username":record["username"],
            "zone":record["zone"],
            "permissions":json.loads(record["permissions"]), "created_at":record["created_at"],
            "expires_at":record["expires_at"], "last_used_at":record.get("last_used_at"),
            "created_by":record["created_by"], "revoked":bool(record["revoked"])}


def build_authenticator(settings: Settings, store=None):
    if settings.auth_backend == "oidc":
        # SSO 后端不验证口令；浏览经 Keycloak 完成后由回调在此开通/签发会话。
        # 复用 PersistentSessions 以保持会话绑定入口、TTL、撤销等全部既有语义。
        tokens, credentials = {}, {}
        authenticator = LocalAuthenticator(
            tokens, credentials, store,
            settings.session_ttl_seconds, settings.session_idle_seconds,
            settings.max_sessions_per_user,
            allowed_zones=settings.zone_registry.session_ids,
        )
        authenticator.sessions = (PersistentSessions(store, settings.session_ttl_seconds,
            settings.session_idle_seconds, settings.max_sessions_per_user, "oidc",
            allowed_zones=settings.zone_registry.session_ids) if store else None)
        authenticator.sso_client = OIDCClient(
            settings.sso_issuer_url, settings.sso_client_id,
            settings.sso_client_secret_file)
        authenticator.bootstrap_admins = {value.strip() for value in settings.bootstrap_admins.split(",") if value.strip()}
        return authenticator
    if settings.auth_backend == "local":
        tokens = local_tokens(settings.dev_users) if settings.dev_tokens_enabled else {}
        return LocalAuthenticator(
            tokens, local_credentials(settings.local_credentials), store,
            settings.session_ttl_seconds, settings.session_idle_seconds,
            settings.max_sessions_per_user,
            allowed_zones=lambda: settings.zone_registry.session_ids,
        )
    raise ValueError("SFSS_AUTH_BACKEND must be local or oidc")


def make_handler(service: SFSSService, authenticator):
    failed_logins = {}
    failed_login_lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        server_version = f"SFSS/{__version__}"
        protocol_version = "HTTP/1.1"

        def setup(self):
            super().setup()
            # Header parsing happens after setup(), so slow clients are bounded
            # even when the trusted gateway is absent or misconfigured.
            self.connection.settimeout(service.settings.request_header_timeout_seconds)

        def log_message(self, fmt, *args):
            print(f"{self.peer_address()} {fmt % args}")

        def peer_address(self):
            if getattr(getattr(self, "server", None), "sfss_unix_socket", False): return "local-unix"
            try: return self.client_address[0]
            except (IndexError, TypeError): return "unknown"

        @property
        def request_id(self):
            if getattr(self, "_request_id", None) is None:
                candidate = self.headers.get("X-Request-ID", "").strip()
                if (not 1 <= len(candidate) <= 128 or
                        any(character not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-" for character in candidate)):
                    candidate = str(uuid.uuid4())
                self._request_id = candidate
            return self._request_id

        def respond(self, status: int, value=None, headers=None):
            body = b"" if value is None else json_bytes(value)
            try:
                unread_body = (int(self.headers.get("Content-Length", "0")) > 0 and
                               not getattr(self, "_body_consumed", False))
            except ValueError:
                unread_body = True
            unread_body = unread_body or getattr(self, "_force_close", False)
            if unread_body:
                # The unread bytes must never be interpreted as another HTTP/1.1
                # request on this connection. Advertise the close before headers
                # are committed, then let handle_method close it after responding.
                self.close_connection = True
            self.send_response(status)
            self.send_header("X-Request-ID", self.request_id)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
            if unread_body:
                self.send_header("Connection", "close")
            if value is not None:
                self.send_header("Content-Type", "application/json; charset=utf-8")
            # 不带正文的状态码（1xx/204/304）按规范不得携带 Content-Length；其余无正文的响应
            # （如 SSO 的 302）同样必须声明长度：HTTP/1.1 长连接下既没有 Content-Length 也不
            # 关闭连接时，客户端（nginx 上游）无从判断正文是否结束，会一直等到 proxy_read_timeout。
            if not (100 <= status < 200 or status in (204, 304)):
                self.send_header("Content-Length", str(len(body)))
            for key, val in (headers or {}).items():
                self.send_header(key, val)
            self.end_headers()
            if body:
                self.wfile.write(body)

        def portal(self):
            """当前请求所属的门户：由可信网关链路带来（数据区按区域，管理区按网关角色）。不经网关的部署里
            请求头是客户端自报的，不作为门户身份，返回 None。"""
            if not service.settings.require_trusted_proxy: return None
            registry = service.settings.zone_registry
            zone = self.zone()
            if zone in registry.ids: return zone
            role = self.gateway_role()
            return role if role in registry.ids else None

        def respond_file(self, path: Path, content_type: str, portal: str = None):
            try:
                body = path.read_bytes()
            except FileNotFoundError:
                raise ServiceError(404, "asset not found")
            if portal:
                # 门户页面带着网关断言的门户（index.html 里 <meta name="sfss-portal"> 的占位）：前端据此知道自己是
                # 哪个门户，不再看请求路径。
                body = body.replace(b'<meta name="sfss-portal" content="">',
                                    f'<meta name="sfss-portal" content="{portal}">'.encode(), 1)
            self.send_response(200)
            self.send_header("X-Request-ID", self.request_id)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(body)

        def respond_text(self, status: int, value: str, content_type: str):
            body = value.encode("utf-8")
            self.send_response(status)
            self.send_header("X-Request-ID", self.request_id)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(body)

        @staticmethod
        def metric_label(value):
            return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')

        @staticmethod
        def scanner_health(scanner):
            try:
                result = scanner.health()
                return {"name":result.scanner, "status":result.status, "detail":result.detail}
            except Exception as exc:
                return {"name":scanner.name, "status":"error",
                        "detail":f"health check failed: {type(exc).__name__}"}

        def metrics(self):
            lines = [
                "# HELP sfss_build_info SFSS build and database schema information.",
                "# TYPE sfss_build_info gauge",
                f'sfss_build_info{{version="{self.metric_label(__version__)}",schema="{service.store.schema_version()}"}} 1',
            ]
            inbound = {row["state"]:row["count"] for row in service.store.all(
                "SELECT state,COUNT(*) AS count FROM objects GROUP BY state")}
            outbound = {row["state"]:row["count"] for row in service.store.all(
                "SELECT state,COUNT(*) AS count FROM outbound_transfers GROUP BY state")}
            lines += ["# TYPE sfss_inbound_objects gauge"]
            for state in ("pending_scan", "scanning", "quarantined", "released", "rejected", "expired"):
                lines.append(f'sfss_inbound_objects{{state="{state}"}} {inbound.get(state, 0)}')
            lines += ["# TYPE sfss_outbound_transfers gauge"]
            for state in ("pending_scan", "scanning", "quarantined", "classified", "pending_approval",
                          "approved", "approval_rejected", "released_to_green", "expired"):
                lines.append(f'sfss_outbound_transfers{{state="{state}"}} {outbound.get(state, 0)}')
            queue = service.queue.health() if hasattr(service.queue, "health") else {}
            workers = queue.get("workers", {})
            lines += ["# TYPE sfss_scan_workers gauge",
                      f'sfss_scan_workers{{state="alive"}} {int(workers.get("alive", 0))}',
                      f'sfss_scan_workers{{state="expected"}} {int(workers.get("expected", 0))}',
                      f'sfss_scan_workers{{state="healthy"}} {int(bool(workers.get("healthy", True)))}']
            lines.append("# TYPE sfss_scan_jobs gauge")
            for state in ("queued", "running", "completed", "failed"):
                lines.append(f'sfss_scan_jobs{{state="{state}"}} {int(queue.get(state, 0))}')
            storage = service.storage_space()
            lines += ["# TYPE sfss_storage_bytes gauge",
                      f'sfss_storage_bytes{{kind="total"}} {storage["total_bytes"]}',
                      f'sfss_storage_bytes{{kind="free"}} {storage["free_bytes"]}',
                      f'sfss_storage_bytes{{kind="reserve"}} {storage["reserve_bytes"]}',
                      f'sfss_storage_bytes{{kind="available_after_reserve"}} {storage["available_bytes"]}',
                      f'sfss_storage_bytes{{kind="capacity"}} {storage["capacity_bytes"]}',
                      f'sfss_storage_bytes{{kind="consumed"}} {storage["consumed_bytes"]}',
                      "# TYPE sfss_storage_used_percent gauge",
                      f'sfss_storage_used_percent {storage["used_percent"]}',
                      "# TYPE sfss_storage_alert gauge",
                      f'sfss_storage_alert {int(storage["alert"])}']
            active_uploads = service.store.one(
                "SELECT COUNT(*) AS value FROM upload_sessions WHERE state IN ('uploading','completing')")["value"]
            lines += ["# TYPE sfss_active_upload_sessions gauge", f"sfss_active_upload_sessions {active_uploads}"]
            audit_count = service.store.one("SELECT COUNT(*) AS value FROM audit_events")["value"]
            lines += ["# TYPE sfss_audit_events_total counter", f"sfss_audit_events_total {audit_count}",
                      "# TYPE sfss_rejected_connections_total counter",
                      f"sfss_rejected_connections_total {int(getattr(getattr(self, 'server', None), 'rejected_connections', 0))}",
                      "# TYPE sfss_runtime_accepted gauge",
                      f"sfss_runtime_accepted {0 if service.runtime_acceptance_errors() else 1}",
                      "# TYPE sfss_maintenance_last_run_seconds gauge",
                      f"sfss_maintenance_last_run_seconds {service.last_maintenance_at}",
                      "# TYPE sfss_maintenance_error gauge",
                      f"sfss_maintenance_error {1 if service.last_maintenance_error else 0}"]
            lines.append("# TYPE sfss_scanner_up gauge")
            for scanner in service.scanners:
                result = self.scanner_health(scanner)
                lines.append(f'sfss_scanner_up{{scanner="{self.metric_label(result["name"])}"}} '
                             f'{1 if result["status"] == "clean" else 0}')
            callback_counts = service.store.one(
                "SELECT COUNT(*) AS total,SUM(CASE WHEN outcome='processed' THEN 1 ELSE 0 END) AS processed,"
                "SUM(CASE WHEN outcome LIKE 'error:%' THEN 1 ELSE 0 END) AS errors FROM approval_callback_events")
            lines += ["# TYPE sfss_approval_callback_events gauge",
                      f'sfss_approval_callback_events{{outcome="total"}} {callback_counts["total"] or 0}',
                      f'sfss_approval_callback_events{{outcome="processed"}} {callback_counts["processed"] or 0}',
                      f'sfss_approval_callback_events{{outcome="error"}} {callback_counts["errors"] or 0}']
            return "\n".join(lines) + "\n"

        def respond_download(self, record, source: Path, method="GET", storage: str = None, on_start=None):
            if service.settings.runtime_secret_errors():
                raise ServiceError(503, "download signing secret is not in the accepted state")
            size = int(record["size"]); start, end = 0, size - 1; status = 200
            range_header = self.headers.get("Range", "").strip()
            if_range = self.headers.get("If-Range", "").strip()
            etag = f'"{record["sha256"]}"'
            if range_header and (not if_range or if_range == etag):
                if not range_header.startswith("bytes=") or "," in range_header:
                    raise ServiceError(416, "only a single byte range is supported")
                value = range_header[6:]
                try:
                    first, separator, last = value.partition("-")
                    if not separator: raise ValueError
                    if first:
                        start = int(first); end = int(last) if last else size - 1
                    else:
                        suffix = int(last)
                        if suffix <= 0: raise ValueError
                        start = max(0, size - suffix); end = size - 1
                    if start < 0 or end < start or start >= size: raise ValueError
                    end = min(end, size - 1)
                except ValueError as exc:
                    self.respond(416, {"error": "requested byte range is not satisfiable"},
                                 {"Content-Range": f"bytes */{size}"})
                    return False
                status = 206
            for attempt in (1, 2):
                try:
                    descriptor = os.open(str(source), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                    break
                except OSError as exc:
                    # S3 的暂存副本可能刚好在 payload_file() 与这里之间被维护任务清掉（它闲置已满一小时，这次请求正好再用它）：
                    # 再落一次盘、重试一次；仍然打不开才报不可用。
                    if attempt == 1 and storage and isinstance(exc, FileNotFoundError):
                        source = service.payload_file(storage); continue
                    raise ServiceError(409, "released payload is unavailable") from exc
            try:
                opened = os.fstat(descriptor)
                if not stat.S_ISREG(opened.st_mode) or opened.st_size != size:
                    raise ServiceError(409, "released payload changed before download")
                length = end - start + 1
                if on_start: on_start()                   # 校验都过了、文件也打开了：下载从这里开始
                self.send_response(status)
                self.send_header("X-Request-ID", self.request_id)
                self.send_header("Content-Type", record["media_type"])
                self.send_header("Content-Length", str(length))
                self.send_header("Content-Disposition", "attachment; filename*=UTF-8''" + quote(record["filename"], safe=""))
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("ETag", etag)
                manifest = f'{record["id"]}\n{size}\n{record["sha256"]}'
                if service.settings.manifest_hmac_key:
                    signature = hmac.new(service.settings.manifest_hmac_key.encode(), manifest.encode(), hashlib.sha256).hexdigest()
                    self.send_header("X-SFSS-Manifest-Signature", signature)
                if status == 206: self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                if method == "HEAD": return True
                stream = os.fdopen(descriptor, "rb")
                descriptor = -1
                stream.seek(start); remaining = length
                with stream:
                    while remaining:
                        block = stream.read(min(1024 * 1024, remaining))
                        if not block: raise ConnectionError("released payload became truncated during download")
                        self.wfile.write(block); remaining -= len(block)
                return True
            finally:
                if descriptor >= 0: os.close(descriptor)

        def handle_sso_request(self, action):
            if service.settings.auth_backend != "oidc":
                raise ServiceError(404, "SSO login is not enabled on this deployment")
            if action == "login":
                zone = human_session_zone(self.headers)
                if zone not in authenticator.sessions.allowed_zones:
                    raise ServiceError(403, "SSO login is not allowed from this entrance")
                now = int(time.time())
                # 待完成的登录只保留 10 分钟：每次发起前清掉过期项
                for stale in [key for key, entry in _SSO_STATES.items() if entry.get("expires", 0) < now]:
                    _SSO_STATES.pop(stale, None)
                # 登录页的可用性探测（fetch，不跟随跳转）：只回答是否启用，不登记待完成登录、不记审计
                if (parse_qs(urlparse(self.path).query).get("probe") or [""])[0] == "1":
                    return self.respond(200, {"sso": True})
                state = secrets.token_urlsafe(24)
                nonce = secrets.token_urlsafe(16)
                verifier = secrets.token_urlsafe(48)
                redirect_uri = self._sso_redirect_uri()
                address = self.client_ip()
                with _SSO_STATES_LOCK:
                    mine = sorted((entry.get("expires", 0), key) for key, entry in _SSO_STATES.items()
                                  if entry.get("addr") == address)
                    for _expires, key in mine[:max(0, len(mine) - _SSO_STATES_PER_SOURCE + 1)]:
                        _SSO_STATES.pop(key, None)
                    while len(_SSO_STATES) >= _SSO_STATES_MAX:
                        _SSO_STATES.pop(min(_SSO_STATES, key=lambda key: _SSO_STATES[key].get("expires", 0)), None)
                    _SSO_STATES[state] = {"zone": zone, "nonce": nonce, "verifier": verifier,
                                          "redirect_uri": redirect_uri, "expires": now + 600, "addr": address}
                url = authenticator.sso_client.authorization_url(redirect_uri, state, nonce, verifier)
                self.audit("system", "session.login", "redirect", details={"sso": True, "zone": zone})
                return self.respond(302, None, {"Location": url, "Cache-Control": "no-store"})
            if action == "callback":
                query = parse_qs(urlparse(self.path).query)
                state = (query.get("state") or [""])[0]
                code = (query.get("code") or [""])[0]
                entry = _SSO_STATES.pop(state, None) if state else None
                if entry is None or entry["expires"] < int(time.time()):
                    raise ServiceError(400, "SSO state is invalid or expired")
                tokens = authenticator.sso_client.exchange(code, entry["redirect_uri"], entry["verifier"])
                claims = authenticator.sso_client.userinfo(tokens["access_token"])
                username = claims["preferred_username"]
                if not valid_username(username):
                    raise ServiceError(401, "SSO identity is not a valid SFSS username")
                is_admin = username in getattr(authenticator, "bootstrap_admins", set())
                # 本机应急管理员只属于主机：已持有本地口令的账号、以及留给它的默认名字，SSO 一律不签发会话——
                # 否则身份服务里一个同名的账号就是平台管理员。SSO 也不为这个名字自动开户：那会抢先建出一个
                # 普通账号，让 stack.sh admin-password 建不出应急管理员。引导管理员（SFSS_BOOTSTRAP_ADMINS
                # 里列出的）不在此列。
                if not is_admin and self._is_host_managed_name(username):
                    self.audit(username, "session.login", "denied", details={"sso": True, "host_managed": True})
                    raise ServiceError(403, "this account is managed on the host and signs in with its local password")
                # 用户名在身份服务里换了一个身份（sub 声明变了）：不登进原来那个人的账号——角色、审批身份和
                # 文件都挂在用户名上。管理员核对之后重置绑定（DELETE /v1/admin/users/<账号>/sso-binding），
                # 下一次登录才记住新的身份。
                subject = str(claims.get("sub") or "").strip()
                remembered = self._sso_subjects().get(username)
                if subject and remembered and remembered != subject:
                    self.audit(username, "session.login", "denied", details={"sso": True, "identity_changed": True})
                    raise ServiceError(403, "a different identity now carries this account name; an administrator "
                                            "must confirm the change before it signs in")
                if subject and remembered != subject:
                    self._remember_sso_subject(username, subject)
                if not service.store.one("SELECT username FROM users WHERE username=?", (username,)):
                    service.store.ensure_user(username, global_admin=is_admin,
                                              role="admin" if is_admin else "user")
                elif is_admin and not service.store.is_global_admin(username):
                    service.store.ensure_user(username, global_admin=True, role="admin")
                email = str(claims.get("email") or "").strip()
                if email and email != service.store.one("SELECT email FROM users WHERE username=?", (username,))["email"]:
                    # 身份服务带回的邮箱变了：发到旧邮箱的处理链接随之作废
                    statements = [("UPDATE users SET email=? WHERE username=?", (email, username)),
                                  approval_workflow.decision_revocation(username, ["email"])]
                    service.store.transaction([statement for statement in statements if statement])
                zone = entry["zone"]
                token = authenticator.sessions.issue(username, zone,
                    audit=self.audit_payload(username, "session.login", "success",
                                             details={"sso": True, "zone": zone}))
                # 登录后回到发起登录的那个门户：地址取自登记过的回调地址，不再按这次请求的头拼
                # （回调请求里的 Host 未必就是浏览器地址栏里的那个）。
                origin = entry["redirect_uri"].rsplit("/v1/auth/sso/callback", 1)[0]
                portal = zone if zone in service.settings.zone_registry.ids else "development"
                # 带网关的部署里每个门户有自己的域名，页面在根路径上；不经网关的部署才按路径区分门户。
                behind_gateway = service.settings.require_trusted_proxy
                location = origin + (f"/{portal}" if portal != "development" and not behind_gateway else "/")
                cookie = (f"{self.session_cookie_name()}={token}; Path=/; "
                          "Max-Age=28800; Secure; HttpOnly; SameSite=Strict")
                return self.respond(302, None, {"Location": location,
                                                "Set-Cookie": cookie,
                                                "Cache-Control": "no-store"})
            raise ServiceError(404, "unknown SSO endpoint")

        def identity_record(self):
            if getattr(self, "_identity", None) is None:
                self._identity = authenticator.authenticate(self.authentication_headers())
                service.store.ensure_user(self._identity.username)
            return self._identity

        @staticmethod
        def session_cookie_name():
            return "__Host-sfss_session"

        def session_cookie_token(self):
            if service.settings.environment != "production" or self.headers.get("Authorization"):
                return None
            values = []
            for header in self.headers.get_all("Cookie", []) or []:
                if len(header) > 4096: return None
                for item in header.split(";"):
                    name, separator, value = item.strip().partition("=")
                    if separator and name == self.session_cookie_name(): values.append(value)
            if len(values) != 1: return None
            token = values[0]
            if not 20 <= len(token) <= 128 or any(
                    character not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
                    for character in token):
                return None
            return token

        def authentication_headers(self):
            token = self.session_cookie_token()
            if not token: return self.headers
            headers = {key:value for key, value in self.headers.items()}
            headers["Authorization"] = "Bearer " + token
            return headers

        def enforce_cookie_csrf(self, method, path):
            if (method in {"POST", "PUT", "PATCH", "DELETE"} and
                    path not in (["v1", "auth", "login"], *APPROVAL_CALLBACK_PATHS) and
                    self.session_cookie_token() and
                    self.headers.get("X-SFSS-CSRF") != "1"):
                raise ServiceError(403, "cookie-authenticated mutation requires CSRF header")

        def identity(self):
            return self.identity_record().username

        def zone(self):
            return self.headers.get("X-SFSS-Zone", "unknown").lower()

        def gateway_role(self):
            return self.headers.get("X-SFSS-Gateway-Role", "").strip().lower()

        def zone_registry(self):
            return service.settings.zone_registry

        def zone_has(self, capability: str) -> bool:
            """当前断言的区域是否具备该传输能力（区域能力来自部署注册表）。"""
            return self.zone() in service.settings.zone_registry.zones_with(capability)

        def require_approval_portal(self):
            """审批入口：请求所在的区域门户必须是管理员开通的入口（管理台「审批流程」页，默认绿区开、红区关）。
            待办、证据、审批决定都经过这里；管理面、审批连接器的回传与不经网关的开发模式不是区域门户，不受它限制。
            被拒的请求由统一出口记入审计（request.denied，带原因与来源区域）。"""
            if not approval_workflow.portal_allowed(service.store, self.zone(), service.settings.zone_registry):
                raise ServiceError(403, "approvals are handled only at a zone portal enabled as an approval entrance")

        def reject_admin_transfer(self, actor: str, capability: str = ""):
            """平台管理员只做管理：任何文件上传/下载都必须使用普通个人账号。

            角色的传输权限同时由接口执行（此前只有页面在用）：can_transfer 为假、或能力清单里没有这项传输的
            角色，自己拼请求也传不了。服务令牌按令牌的权限判定，不看角色；没有角色定义的账号沿用放行。
            """
            if service.store.is_global_admin(actor):
                raise ServiceError(403, "platform administrators may not upload or download files; "
                                        "use a personal account")
            if not capability or self.identity_record().credential_type == "service":
                return
            role = self._get_user_role(actor)
            # 这里的 403 和别的拒绝一样由请求处理统一记进审计（request.denied，原因里带着是哪一项传输）
            if not _role_can_transfer(service.store, role) or not _role_has_capability(service.store, role, capability):
                raise ServiceError(403, "the role of this account does not allow " + capability)

        def is_trusted_proxy(self):
            return (getattr(getattr(self, "server", None), "sfss_unix_socket", False) or
                    ip_in_cidrs(self.peer_address(), service.settings.trusted_zone_proxy_cidrs))

        def client_ip(self):
            if self.is_trusted_proxy():
                forwarded = self.headers.get("X-Forwarded-For", "").split(",", 1)[0].strip()
                try:
                    if forwarded: return str(ipaddress.ip_address(forwarded))
                except ValueError: pass
            return self.peer_address()

        def enforce_gateway_boundary(self, path):
            settings = service.settings
            method = getattr(self, "_request_method", "")
            if settings.require_trusted_proxy and not self.is_trusted_proxy():
                raise ServiceError(403, "request did not arrive through a trusted zone gateway")
            if settings.require_forwarded_https and self.headers.get("X-Forwarded-Proto", "").lower() != "https":
                raise ServiceError(403, "trusted gateway did not assert HTTPS")
            if settings.require_trusted_proxy:
                registry = settings.zone_registry
                role = self.gateway_role()
                if role not in registry.ids:
                    raise ServiceError(403, "trusted gateway identity is missing or invalid")
                if registry.is_data(role) and self.zone() != role:
                    raise ServiceError(403, "gateway identity and asserted zone do not match")
                if registry.is_management(role) and self.zone() in registry.data_ids:
                    raise ServiceError(403, "management gateway cannot assert a data zone")
                # 审批决定（/v1/outbound/<id>/decision）不再只限管理面：平台内审批流程的审批人是域用户，在区域门户
                # 处理待办。处理器按提供者区分——本地审批与企业微信仍只接受管理面。
                management_route = (
                    # 门户页面在管理台网关的根路径上：属于管理面，与 /v1/admin 一样受管理来源网段限制。
                    (not path and registry.is_management(role)) or
                    path in ([f"{zone_id}"] for zone_id in registry.management_ids) or
                    path == ["v1", "admin"] or path[:2] == ["v1", "admin"] or
                    path in (["ready"], ["metrics"]) or path in APPROVAL_CALLBACK_PATHS or
                    (method == "GET" and len(path) == 3 and path[:2] == ["v1", "outbound"] and
                     registry.is_management(self.gateway_role()))
                )
                if management_route and not registry.is_management(role):
                    raise ServiceError(403, "operation is available only through the management gateway")
            is_admin = ((not path and service.settings.require_trusted_proxy
                         and service.settings.zone_registry.is_management(self.gateway_role())) or
                        path in ([f"{zone_id}"] for zone_id in service.settings.zone_registry.management_ids) or
                        path in (["ready"], ["metrics"]) or path[:2] == ["v1", "admin"] or
                        path in APPROVAL_CALLBACK_PATHS or
                        (method == "GET" and len(path) == 3 and path[:2] == ["v1", "outbound"] and
                         service.settings.zone_registry.is_management(self.gateway_role())))
            if is_admin and not ip_in_cidrs(self.client_ip(), service.management_source_cidrs):
                raise ServiceError(403, "management plane source address is not allowed")

        def enforce_runtime_acceptance(self, method, path):
            if not service.runtime_acceptance_errors():
                return
            # Keep only authentication, observability, configuration rollback,
            # and credential/session containment available during drift.
            if path in (["v1", "auth", "login"], ["v1", "auth", "logout"], ["v1", "me"]):
                return
            if method == "GET" and path[:2] == ["v1", "admin"]:
                return
            # 配置回滚通道：漂移期间仍允许管理员修正传输配置与内容类型白名单，
            # 否则一次误配就会让系统关闭且无法通过界面纠正。读取类 GET /v1/admin 已在上方放行。
            if method == "PUT" and path in (["v1", "admin", "config"], ["v1", "admin", "content-types"]):
                return
            if (method == "POST" and
                    (path == ["v1", "admin", "sessions", "revoke-all"] or
                     (len(path) == 5 and path[:3] == ["v1", "admin", "users"] and
                      path[4] == "revoke-sessions"))):
                return
            if (method == "PUT" and len(path) == 4 and path[:3] == ["v1", "admin", "users"]):
                return
            if (method == "PUT" and len(path) == 4 and
                    path[:3] == ["v1", "admin", "service-identities"]):
                return
            if (method == "DELETE" and len(path) == 4 and
                    path[:3] == ["v1", "admin", "service-tokens"]):
                return
            raise ServiceError(503, "production runtime configuration is not in the accepted state")

        def audit(self, actor, action, outcome, object_id=None, details=None):
            service.store.audit(**self.audit_payload(actor, action, outcome, object_id, details))

        def audit_payload(self, actor, action, outcome, object_id=None, details=None):
            context = dict(details or {})
            identity = getattr(self, "_identity", None)
            if identity and identity.credential_type == "service":
                context.update({"credential_type":"service", "service_token_id":identity.token_id})
            return {"request_id":self.request_id, "actor":actor, "action":action,
                    "object_id":object_id, "outcome":outcome,
                    "source_zone":self.zone(), "remote_addr":self.client_ip(),
                    "details":context}

        def require_service_permission(self, identity, permission: str):
            if identity.credential_type != "service": return
            if identity.zone != self.zone() or permission not in identity.permissions:
                raise ServiceError(403, "service token scope does not permit this operation")

        def enforce_service_scope(self, method: str, path, identity):
            if identity.credential_type != "service": return
            if self.zone() != identity.zone:
                raise ServiceError(403, "service token is bound to a different zone")
            if method == "GET" and path in (["v1", "me"], ["v1", "objects"], ["v1", "outbound"]): return
            if path == ["v1", "objects"] and method == "POST":
                self.require_service_permission(identity, "inbound_upload"); return
            if path == ["v1", "outbound"] and method == "POST":
                self.require_service_permission(identity, "outbound_upload"); return
            if path == ["v1", "uploads"]:
                # Direction/zone consistency is re-checked when the session body is read.
                return
            if path[:2] == ["v1", "uploads"] and len(path) >= 3:
                session = service.store.one("SELECT actor,direction FROM upload_sessions WHERE id=?", (path[2],))
                if not session: raise ServiceError(404, "upload session not found")
                if session["actor"] != identity.username:
                    raise ServiceError(403, "service token does not own this upload session")
                permission = "inbound_upload" if session["direction"] == "inbound" else "outbound_upload"
                self.require_service_permission(identity, permission); return
            if path[:2] == ["v1", "objects"] and len(path) >= 3:
                permission = "inbound_upload"
                if len(path) == 4 and path[3] == "download": permission = "inbound_download"
                record = service.store.one("SELECT uploader FROM objects WHERE id=?", (path[2],))
                if record and record["uploader"] != identity.username:
                    raise ServiceError(404, "object not found")
                self.require_service_permission(identity, permission); return
            if path[:2] == ["v1", "outbound"] and len(path) >= 3:
                if len(path) == 4 and path[3] == "decision":
                    raise ServiceError(403, "service tokens cannot approve transfers")
                zone_caps = service.settings.zone_registry.capabilities_of(identity.zone)
                permission = "outbound_download" if "outbound_download" in zone_caps else "outbound_upload"
                if len(path) == 4 and path[3] == "download":
                    record = service.store.one("SELECT uploader FROM outbound_transfers WHERE id=?", (path[2],))
                    if record and record["uploader"] != identity.username:
                        raise ServiceError(404, "outbound transfer not found")
                elif len(path) == 3 and method == "GET":
                    record = service.store.one(
                        "SELECT uploader,state FROM outbound_transfers WHERE id=?", (path[2],))
                    if record and (record["uploader"] != identity.username or
                                   ("outbound_download" in zone_caps and record["state"] != "released_to_green")):
                        raise ServiceError(404, "outbound transfer not found")
                self.require_service_permission(identity, permission); return
            raise ServiceError(403, "service token cannot access this endpoint")

        def read_json(self):
            try: length = int(self.headers.get("Content-Length", "0"))
            except ValueError as exc: raise ServiceError(400, "invalid JSON content length") from exc
            if length <= 0 or length > 64 * 1024:
                raise ServiceError(400, "invalid JSON content length")
            try:
                value = json.loads(self.rfile.read(length)); self._body_consumed = True; return value
            except (TimeoutError, OSError) as exc:
                raise ServiceError(408, "the request body was not received in time") from exc
            except Exception as exc:
                raise ServiceError(400, "invalid JSON") from exc

        def read_body_before_authentication(self, read):
            """读取认证之前的请求体（登录、审批回传）：套接字超时暂时收到 30 秒以内，读完恢复。

            这之前套接字超时是 3600 秒的 I/O 上限，而网关不缓冲请求体：一个只发请求头不发请求体的连接
            就能占住一个工作线程一小时。超时或没读完的请求之后这条连接不再使用。
            """
            previous = None
            if hasattr(self, "connection"):
                previous = self.connection.gettimeout()
                self.connection.settimeout(min(30, service.settings.request_io_timeout_seconds))
            try:
                return read()
            except ServiceError:
                # 请求体没读完（超时、长度不对）时这条连接不能接着用；读完了之后的正常错误响应不受影响
                if not getattr(self, "_body_consumed", False): self._force_close = True
                raise
            except (TimeoutError, OSError) as exc:
                self._force_close = True
                raise ServiceError(408, "the request body was not received in time") from exc
            finally:
                if previous is not None: self.connection.settimeout(previous)

        def read_limited_body(self, maximum=64 * 1024):
            try: length = int(self.headers.get("Content-Length", "0"))
            except ValueError as exc: raise ServiceError(400, "invalid content length") from exc
            if length <= 0 or length > maximum: raise ServiceError(400, "invalid content length")
            body = self.rfile.read(length); self._body_consumed = True
            if len(body) != length: raise ServiceError(400, "request body shorter than Content-Length")
            return body

        def handle_approval_callback(self):
            if service.settings.environment == "production" and (
                    service.settings.runtime_secret_errors() or service.settings.approval_relay_errors()):
                raise ServiceError(503, "approval callback secrets are not in the accepted state")
            key = service.settings.approval_relay_callback_hmac_key
            if len(key) < 32: raise ServiceError(503, "approval callback is not configured")
            timestamp = self.headers.get("X-SFSS-Approval-Timestamp", "").strip()
            nonce = self.headers.get("X-SFSS-Approval-Nonce", "").strip()
            signature = self.headers.get("X-SFSS-Approval-Signature", "").strip().lower()
            safe = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
            try: timestamp_value = int(timestamp)
            except ValueError as exc: raise ServiceError(401, "invalid approval callback timestamp") from exc
            now = int(time.time()); skew = service.settings.approval_callback_max_skew_seconds
            if abs(now - timestamp_value) > skew: raise ServiceError(401, "approval callback timestamp is outside the allowed window")
            if not 1 <= len(nonce) <= 128 or any(ch not in safe for ch in nonce):
                raise ServiceError(401, "invalid approval callback nonce")
            if len(signature) != 64 or any(ch not in "0123456789abcdef" for ch in signature):
                raise ServiceError(401, "invalid approval callback signature")
            body = self.read_limited_body()
            expected = relay_signature(key, timestamp, nonce, body)
            if not hmac.compare_digest(signature, expected):
                raise ServiceError(401, "invalid approval callback signature")
            payload_hash = hashlib.sha256(body).hexdigest()
            previous = service.store.one("SELECT payload_hash FROM integration_nonces WHERE nonce=?", (nonce,))
            if previous and previous["payload_hash"] != payload_hash:
                raise ServiceError(409, "approval callback nonce was reused with a different payload")
            if not previous:
                try:
                    service.store.execute(
                        "INSERT INTO integration_nonces(nonce,payload_hash,expires_at) VALUES(?,?,?)",
                        (nonce, payload_hash, now + 2 * skew),
                    )
                except Exception:
                    previous = service.store.one("SELECT payload_hash FROM integration_nonces WHERE nonce=?", (nonce,))
                    if not previous or previous["payload_hash"] != payload_hash:
                        raise ServiceError(409, "approval callback nonce replay conflict")
            try: event = json.loads(body)
            except Exception as exc: raise ServiceError(400, "invalid approval callback JSON") from exc
            # 同一条签名通道承接两代协议：带 version=2 的是审批连接器（企业微信 / 飞书卡片、邮件处理页的决定、
            # IM 账号绑定码），其余沿用旧的企业微信中继协议（wecom 提供者）。
            if isinstance(event, dict) and event.get("version") == 2:
                result = service.process_connector_event(event, payload_hash)
                if "transfer" in result:
                    transfer = result.pop("transfer")
                    self.audit("approval-connector", "approval.connector.decision", result["status"], transfer["id"],
                               {"event_id": event.get("event_id"), "channel": event.get("channel")})
                    return self.respond(200, {**result, "transfer": outbound_view(service, transfer)})
                return self.respond(200, result)
            result = service.process_approval_callback(event, payload_hash)
            transfer = result.pop("transfer")
            self.audit("approval-relay", "outbound.approval.callback", result["status"],
                       transfer["id"],
                       {"event_id":event.get("event_id"), "approval_id":event.get("approval_id")})
            return self.respond(200, {**result, "transfer":outbound_view(service, transfer)})

        def validate_request_framing(self):
            lengths = self.headers.get_all("Content-Length", [])
            if self.headers.get("Transfer-Encoding") or len(lengths) > 1:
                self._force_close = True
                raise ServiceError(400, "unsupported or ambiguous request framing")
            if lengths:
                try: length = int(lengths[0])
                except ValueError as exc:
                    self._force_close = True; raise ServiceError(400, "invalid Content-Length") from exc
                if length < 0:
                    self._force_close = True; raise ServiceError(400, "invalid Content-Length")

        def list_parameters(self):
            try:
                values = parse_qs(urlparse(self.path).query, keep_blank_values=True,
                                  strict_parsing=True, max_num_fields=3)
            except ValueError as exc:
                raise ServiceError(400, "invalid list query") from exc
            if set(values) - {"limit", "cursor"} or any(len(items) != 1 for items in values.values()):
                raise ServiceError(400, "invalid list query")
            raw_limit = values.get("limit", ["500"])[0]
            if (not raw_limit.isascii() or not raw_limit.isdecimal() or len(raw_limit) > 3):
                raise ServiceError(400, "limit must be an integer from 1 to 500")
            limit = int(raw_limit)
            if not 1 <= limit <= 500 or str(limit) != raw_limit:
                raise ServiceError(400, "limit must be an integer from 1 to 500")
            raw_cursor = values.get("cursor", [None])[0]
            try:
                cursor = decode_cursor(raw_cursor) if raw_cursor is not None else None
            except CursorError as exc:
                raise ServiceError(400, "invalid cursor") from exc
            return limit, cursor

        def paged_rows(self, table, where, parameters, limit, cursor):
            if table not in {"objects", "outbound_transfers"}:
                raise ValueError("unsupported pagination table")
            clauses = [where]
            args = list(parameters)
            if cursor is not None:
                clauses.append("(created_at < ? OR (created_at = ? AND id < ?))")
                args.extend((cursor[0], cursor[0], cursor[1]))
            args.append(limit + 1)
            rows = service.store.all(
                f"SELECT * FROM {table} WHERE {' AND '.join(clauses)} "
                "ORDER BY created_at DESC,id DESC LIMIT ?", args)
            more = len(rows) > limit
            rows = rows[:limit]
            next_cursor = encode_cursor(rows[-1]["created_at"], rows[-1]["id"]) if more and rows else None
            return rows, next_cursor

        def _handle_admin_roles(self, method, path):
            import json as _json
            actor = self.identity()
            # 按账号的管理员标志判定，不按角色名：用旧字段 global_admin 降级之后角色可能还是 admin（修了写入，
            # 这里再兜一层），而角色一改又会把该角色所有持有人的 global_admin 置 1——被降级的人不能走到这里。
            if not service.store.is_global_admin(actor):
                raise ServiceError(403, "platform administrator required")
            if method == "GET" and len(path) == 3:
                return self.respond(200, {"roles": get_all_roles(service.store)})
            if method == "POST" and len(path) == 3:
                data = self.read_json()
                try:
                    role = create_role(service.store, data, actor)
                except ValueError as exc:
                    raise ServiceError(400, str(exc)) from None
                self.audit(actor, "admin.role.create", "success", details={"id": role["id"]})
                return self.respond(201, role)
            if method == "PUT" and len(path) == 4:
                data = self.read_json()
                try:
                    role = update_role(service.store, path[3], data, actor)
                except ValueError as exc:
                    raise ServiceError(400, str(exc)) from None
                # 同步使用该角色的用户的 global_admin/approver 缓存标志，连同审计记录（同一个事务）
                service.store.transaction_audited([(
                    "UPDATE users SET global_admin=?, approver=? WHERE role=?",
                    (1 if _role_is_admin(service.store, path[3]) else 0,
                     1 if _role_can_approve(service.store, path[3]) else 0,
                     path[3]))], audit=self.audit_payload(actor, "admin.role.update", "success", details={"id": path[3]}))
                return self.respond(200, role)
            if method == "DELETE" and len(path) == 4:
                try:
                    delete_role(service.store, path[3])
                except ValueError as exc:
                    raise ServiceError(400, str(exc)) from None
                self.audit(actor, "admin.role.delete", "success", details={"id": path[3]})
                return self.respond(204)
            raise ServiceError(404, "route not found")

        def _get_user_role(self, username):
            row = service.store.one("SELECT role FROM users WHERE username=?", (username,))
            return row["role"] if row else "user"

        def _local_passwords_managed_on_host(self):
            """SSO 部署里，本地账号的口令只能在主机上用 sfss-admin 设置或重置；网页只管理角色与状态。"""
            return service.settings.auth_backend != "local"

        def _is_emergency_administrator(self, username):
            """持有本地口令的账号，即能从登录框进入的本机应急管理员。"""
            return bool(service.store.one("SELECT 1 AS ok FROM local_accounts WHERE username=?", (username,)))

        def _is_host_managed_name(self, username):
            """只能用本地口令登录的账号名：已持有本地口令的，以及留给本机应急管理员的默认名字（哪怕还没有创建）。"""
            return username == EMERGENCY_ADMIN or self._is_emergency_administrator(username)

        def _sso_redirect_uri(self):
            """本次登录的回调地址：按转发的 Host 拼出来之后，必须是配置里登记的回调地址（SFSS_SSO_REDIRECT_URIS，
            与身份服务里登记的一致）之一，并按登记的写法交给身份服务。

            此前直接拿请求头里的 Host 去拼：网关原样转发客户端的 Host，身份服务若接受通配的回调地址，
            打开精心构造的登录链接的人，他的会话就被发到别人指定的主机。没有登记回调地址的开发环境沿用
            拼出来的地址；生产部署的预检要求登记。
            """
            proto = self.headers.get("X-Forwarded-Proto", "https").lower()
            host = (self.headers.get("X-Forwarded-Host") or self.headers.get("Host", "")).split(",")[0].strip().lower()
            candidate = f"{proto}://{host}/v1/auth/sso/callback"
            registered = [value.strip() for value in service.settings.sso_redirect_uris.replace(" ", ",").split(",")
                          if value.strip()]
            if not registered:
                return candidate
            matched = [value for value in registered if _same_redirect_uri(value, candidate)]
            if not matched:
                self.audit("system", "session.login", "denied", details={"sso": True, "unregistered_redirect": True})
                raise ServiceError(400, "this address is not a registered SSO callback; open the portal at its own address")
            return matched[0]

        def _sso_subjects(self):
            try:
                value = json.loads(service.store.get_config(_SSO_SUBJECTS_KEY, "{}"))
            except (TypeError, ValueError):
                return {}
            return value if isinstance(value, dict) else {}

        def _remember_sso_subject(self, username, subject):
            with _SSO_SUBJECTS_LOCK:
                subjects = self._sso_subjects()
                subjects[username] = subject[:128]
                service.store.set_config(_SSO_SUBJECTS_KEY, json.dumps(subjects, sort_keys=True), "system")

        def _forget_sso_subject(self, username):
            with _SSO_SUBJECTS_LOCK:
                subjects = self._sso_subjects()
                if subjects.pop(username, None) is not None:
                    service.store.set_config(_SSO_SUBJECTS_KEY, json.dumps(subjects, sort_keys=True), "system")

        def _may_hold_administrator_role(self, username):
            """SSO 部署里只有两类账号可以是平台管理员：主机上用 sfss-admin 创建的本地账号（持有本地口令），
            以及 SFSS_BOOTSTRAP_ADMINS 明确列出的引导账号。其余经 SSO 登录的账号一律是普通用户。"""
            return (self._is_emergency_administrator(username)
                    or username in getattr(authenticator, "bootstrap_admins", set()))

        def _handle_admin_audit(self, service, actor):
            """审计日志的查询与导出（GET /v1/admin/audit，仅平台管理员）。

            条件放在查询串里，全部可选：action、actor、outcome、zone、object（精确匹配），since、until（纪元秒），
            limit（1 到 1000，缺省 500）。format=csv 导出当前条件下的全部事件，最多 AUDIT_EXPORT_LIMIT 条，超过就请
            调用方缩小范围（不悄悄截断）。此前页面只有最近 500 条、不能筛选，要完整的只能停服后在主机上 export-audit。
            """
            if not service.store.is_global_admin(actor):
                raise ServiceError(403, "platform administrator required")
            query = parse_qs(urlparse(self.path).query)
            def text(name):
                return (query.get(name) or [""])[0].strip()
            filters = {name: text(name) for name in AUDIT_FILTER_COLUMNS if text(name)}
            for name in ("since", "until"):
                value = text(name)
                if value:
                    if not value.isdigit() or len(value) > 12:
                        raise ServiceError(400, f"{name} must be a number of seconds since the epoch")
                    filters[name] = int(value)
            limit = text("limit") or "500"
            if not limit.isdigit() or not 1 <= int(limit) <= 1000:
                raise ServiceError(400, "limit must be between 1 and 1000")
            clauses, arguments = [], []
            for name, column in AUDIT_FILTER_COLUMNS.items():
                if name in filters:
                    clauses.append(f"{column}=?"); arguments.append(filters[name])
            if "since" in filters: clauses.append("timestamp>=?"); arguments.append(filters["since"])
            if "until" in filters: clauses.append("timestamp<=?"); arguments.append(filters["until"])
            where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
            if text("format") == "csv":
                rows = service.store.all(f"SELECT * FROM audit_events{where} ORDER BY id DESC LIMIT ?",
                                         (*arguments, AUDIT_EXPORT_LIMIT + 1))
                if len(rows) > AUDIT_EXPORT_LIMIT:
                    raise ServiceError(413, "too many events for one export; narrow the filter")
                self.audit(actor, "audit.export", "success", details={"filters": filters, "count": len(rows)})
                return self.respond_csv(f"sfss-audit-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}.csv", audit_csv(rows))
            rows = service.store.all(f"SELECT * FROM audit_events{where} ORDER BY id DESC LIMIT ?", (*arguments, int(limit)))
            self.audit(actor, "audit.list", "success", details={"filters": filters, "count": len(rows)})
            return self.respond(200, {"events": rows, "filters": filters, "limit": int(limit)})

        def respond_csv(self, filename: str, text: str):
            body = text.encode("utf-8")
            self.send_response(200)
            self.send_header("X-Request-ID", self.request_id)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
            self.send_header("Content-Security-Policy", "sandbox")
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _handle_storage_alert(self, service, actor):
            """保存存储空间的占用提醒阈值（PUT /v1/admin/storage-alert，仅平台管理员）。

            阈值不计入配置指纹：保存即生效，后台维护任务下一轮就按新阈值判断，不用停机重新封存。
            """
            if not service.store.is_global_admin(actor):
                raise ServiceError(403, "platform administrator required")
            data = self.read_json()
            try:
                percent = int(str(data.get("percent", "")).strip())
            except (AttributeError, TypeError, ValueError):
                raise ServiceError(400, "storage alert threshold must be a whole number of percent") from None
            if not 1 <= percent <= 99:
                raise ServiceError(400, "storage alert threshold must be between 1 and 99")
            before = service.storage_alert_percent()
            # 配置写入与审计记录在同一个事务里：此前先提交、再单独写审计，中间崩溃就没有记录
            service.store.transaction_audited(
                service.store.config_statements([("storage_alert_percent", str(percent))], actor),
                audit=self.audit_payload(actor, "admin.storage_alert.update", "success", details={"before": before, "after": percent}))
            return self.respond(200, {"percent": percent, "space": service.storage_space()})

        def _handle_user_delete(self, username):
            import json as _json
            actor = self.identity()
            if not service.store.is_global_admin(actor):
                raise ServiceError(403, "platform administrator required")
            if username == actor:
                raise ServiceError(409, "cannot delete yourself")
            if self._local_passwords_managed_on_host() and self._is_emergency_administrator(username):
                raise ServiceError(403, "the emergency administrator is managed on the host with sfss-admin")
            remaining = service.store.one(
                "SELECT COUNT(*) AS n FROM users WHERE global_admin=1 AND enabled=1 AND username<>?",
                (username,))
            if remaining and remaining["n"] == 0 and service.store.is_global_admin(username):
                raise ServiceError(409, "cannot delete the last admin")
            if not service.store.one("SELECT username FROM users WHERE username=?", (username,)):
                raise ServiceError(404, "user not found")
            # 这个人在审批流程里的身份随之去掉，在途申请的快照里也去掉；当前级别一个人不剩的申请按驳回结束。
            # 不然这个人用 SSO 一登录，账号就被自动重建，审批身份原样还在。
            retired = service.retire_approver(username, actor)
            sessions = [row["id"] for row in service.store.all("SELECT id FROM upload_sessions WHERE actor=?", (username,))]
            # FK 约束：引用必须指向合法用户，用系统占位用户承接
            if not service.store.one("SELECT username FROM users WHERE username='system:deleted'"):
                service.store.transaction([(
                    "INSERT INTO users(username, principal_type, enabled, role) VALUES('system:deleted','service',0,'service')",
                    ())])
            # 删除与审计记录在同一个事务里：中途崩溃不会留下“人删了、没有记录”的状态。
            service.store.transaction_audited([
                ("DELETE FROM local_accounts WHERE username=?", (username,)),
                ("DELETE FROM auth_sessions WHERE username=?", (username,)),
                ("DELETE FROM service_tokens WHERE username=?", (username,)),
                ("DELETE FROM upload_parts WHERE upload_id IN (SELECT id FROM upload_sessions WHERE actor=?)", (username,)),
                ("DELETE FROM upload_sessions WHERE actor=?", (username,)),
                ("UPDATE objects SET uploader='system:deleted' WHERE uploader=?", (username,)),
                ("UPDATE outbound_transfers SET uploader='system:deleted' WHERE uploader=?", (username,)),
                ("DELETE FROM approval_level_approvers WHERE username=?", (username,)),
                ("DELETE FROM approval_im_bindings WHERE username=?", (username,)),
                ("DELETE FROM users WHERE username=?", (username,)),
            ], audit=self.audit_payload(actor, "admin.user.delete", "success", username,
                                        details={"approval_requests_closed": retired}))
            # 身份服务里这个名字以后给谁都不继承这个账号：下次 SSO 登录会开一个新账号
            self._forget_sso_subject(username)
            for session_id in sessions:                   # 他还没传完的分片文件随之删掉（此前只删数据库里的行）
                service.discard_staging(session_id)
            return self.respond(204)

        def _handle_user_sso_binding_reset(self, username):
            """身份服务把一个用户名改派给了另一个人之后，SSO 回调拒绝这个名字登录（sub 变了）。管理员核对
            之后在这里重置绑定：下一次登录记住新的身份。账号的角色、审批身份和文件保持不变。"""
            actor = self.identity()
            if not service.store.is_global_admin(actor):
                raise ServiceError(403, "platform administrator required")
            if not service.store.one("SELECT 1 AS ok FROM users WHERE username=?", (username,)):
                raise ServiceError(404, "user not found")
            forgotten = bool(self._sso_subjects().get(username))
            self._forget_sso_subject(username)
            self.audit(actor, "admin.sso_binding.reset", "success", object_id=username,
                       details={"had_binding": forgotten})
            return self.respond(200, {"username": username, "binding": "reset"})

        def dispatch(self, method):
            path = [unquote(piece) for piece in urlparse(self.path).path.split("/") if piece]
            if (path in APPROVAL_CALLBACK_PATHS or
                    (len(path) >= 3 and path[:3] == ["v1", "admin", "outbound"]) or
                    path[:2] == ["v1", "outbound"] or
                    (len(path) == 3 and path[:2] == ["v1", "admin"] and
                     path[2] == "outbound-policy")):
                service.require_workflow("outbound")
            if ((len(path) >= 3 and path[:3] == ["v1", "admin", "objects"]) or
                    path[:2] == ["v1", "objects"]):
                service.require_workflow("inbound")
            if path != ["health"]: self.enforce_gateway_boundary(path)
            web_dir = Path(__file__).parent / "web"
            if method == "GET" and not path:
                # 门户页面在每个网关自己域名的根路径上；页面里带上网关断言的门户。
                return self.respond_file(web_dir / "index.html", "text/html; charset=utf-8", portal=self.portal())
            if method == "GET" and len(path) == 1 and path[0] in service.settings.zone_registry.ids:
                if service.settings.require_trusted_proxy:
                    # 带网关时每个门户有自己的域名，页面在根路径上：按门户名区分的路径不再提供。
                    raise ServiceError(404, "not found")
                # 不经网关的部署（本机开发）靠路径区分各门户的页面。
                return self.respond_file(web_dir / "index.html", "text/html; charset=utf-8")
            if method == "GET" and path == ["theme-init.js"]:
                return self.respond_file(web_dir / "theme-init.js", "text/javascript; charset=utf-8")
            if method == "GET" and path == ["app.js"]:
                return self.respond_file(web_dir / "app.js", "text/javascript; charset=utf-8")
            if method == "GET" and path == ["styles.css"]:
                return self.respond_file(web_dir / "styles.css", "text/css; charset=utf-8")
            if method == "GET" and len(path) == 2 and path[0] == "assets":
                # 静态品牌素材：仅允许白名单内的字面文件名，禁止目录穿越与任意文件读取。
                import re as _re
                name = path[1]
                if not _re.fullmatch(r"[a-z0-9-]+\.(png|svg|ico|webp)", name):
                    raise ServiceError(404, "not found")
                asset = web_dir / "assets" / name
                if not asset.is_file():
                    raise ServiceError(404, "not found")
                media = {"png": "image/png", "svg": "image/svg+xml",
                         "ico": "image/x-icon", "webp": "image/webp"}[name.rsplit(".", 1)[1]]
                return self.respond_file(asset, media)
            if method == "GET" and path == ["favicon.ico"]:
                return self.respond(204)
            if method == "GET" and path == ["health"]:
                service.store.one("SELECT 1 AS ok")
                payload = {"status": "ok"}
                # 存活探针保持最小。登录页在登录之前就要显示所在门户的标题，用 /health?portal=1 额外取回：
                # 这条路径各网关本来就放行，不必为一个新路径改全部网关模板。区域身份由可信网关链路带来
                # （蓝区按网关证书写入 X-SFSS-Zone），不带区域身份的访问仍然只得到状态本身。
                if (parse_qs(urlparse(self.path).query).get("portal") or [""])[0] == "1":
                    zone = self.zone()
                    title = (labels.portal_titles(service.effective_zones()).get(zone)
                             if zone in service.settings.zone_registry.ids else None)
                    payload["portal"] = {"zone": zone, **title} if title else None
                return self.respond(200, payload)
            if method == "GET" and path == ["v1", "gateway", "heartbeat"]:
                # 区域网关容器内的心跳（部署包 gateway-entrypoint.sh），只用于管理台判断区域“在线”。
                # 区域身份来自可信网关链路：蓝区按网关的 mTLS 证书写入 X-SFSS-Zone 与 X-SFSS-Gateway-Role。
                # 管理区网关不带区域（管理面没有“区域”），它的身份在网关角色里。
                zone = self.zone()
                if zone not in service.settings.zone_registry.ids:
                    zone = self.gateway_role()
                return self.respond(200, service.record_gateway_heartbeat(zone))
            if method == "GET" and path == ["ready"]:
                service.store.one("SELECT 1 AS ok")
                results = [self.scanner_health(scanner) for scanner in service.scanners]
                storage = service.storage_status()
                relay_required = bool(service.store.one(
                    "SELECT id FROM outbound_policy WHERE enabled=1 AND approval_provider='wecom' LIMIT 1"))
                relay_errors = service.settings.approval_relay_errors() if relay_required else []
                secret_errors = service.settings.runtime_secret_errors()
                artifact_errors = service.security_artifact_errors()
                fingerprint = service.settings.configuration_fingerprint(service.settings.sealed_configuration(service.store))
                configuration_ok = (service.settings.environment != "production" or
                                    fingerprint == service.settings.expected_config_sha256)
                maintenance_age = max(0, int(time.time()) - service.last_maintenance_at) if service.last_maintenance_at else None
                maintenance_ok = (not service.last_maintenance_error and maintenance_age is not None and
                                  maintenance_age <= max(60, service.settings.maintenance_interval_seconds * 3))
                queue = service.queue.health() if hasattr(service.queue, "health") else {}
                worker_health = queue.get("workers", {})
                workers_ok = bool(worker_health.get("healthy", True))
                ready = (all(result["status"] == "clean" for result in results) and
                         storage["available_bytes"] > 0 and not relay_errors and
                         not secret_errors and not artifact_errors and configuration_ok and maintenance_ok and workers_ok)
                return self.respond(200 if ready else 503, {
                    "status":"ready" if ready else "degraded",
                    "deployment_mode":service.settings.deployment_mode,
                    "scanners":results,
                    "queue":queue,
                    "storage":storage,
                    "maintenance":{"status":"ok" if maintenance_ok else "degraded",
                                   "last_run":service.last_maintenance_at,
                                   "age_seconds":maintenance_age,
                                   "error":service.last_maintenance_error or None},
                    "approval_relay":{"required":relay_required,
                                      "status":"configured" if relay_required and not relay_errors else
                                               "degraded" if relay_required else "not_required"},
                    "secrets":{"status":"configured" if not secret_errors else "degraded"},
                    "security_artifacts":{"status":"accepted" if not artifact_errors else "drifted"},
                    "configuration":{"status":"accepted" if configuration_ok else "drifted",
                                     "sha256":fingerprint,
                                     "release_id":service.settings.release_id,
                                     "python":platform.python_version()},
                })
            if method == "GET" and path == ["metrics"]:
                return self.respond_text(200, self.metrics(), "text/plain; version=0.0.4; charset=utf-8")
            self.enforce_runtime_acceptance(method, path)
            self.enforce_cookie_csrf(method, path)
            if method == "POST" and path in APPROVAL_CALLBACK_PATHS:
                # 签名在读完请求体之后才校验：读取只给很短的时间
                return self.read_body_before_authentication(self.handle_approval_callback)

            if method == "POST" and path == ["v1", "auth", "login"]:
                # 认证之前的请求体只给很短的读取时间。此前沿用 3600 秒的 I/O 上限，而网关不缓冲请求体：
                # 一个只发请求头不发请求体的连接就能占住一个工作线程一小时，约 128 个这样的连接就让
                # 整个核心不再受理任何请求（2026-12 的安全审计）。
                data = self.read_body_before_authentication(self.read_json)
                username = str(data.get("username", ""))
                if not valid_username(username): raise AuthenticationError("invalid username or password")
                entrance = human_session_zone(self.headers)
                if service.settings.auth_backend != "local":
                    if not service.store.one("SELECT 1 AS ok FROM local_accounts WHERE username=?", (username,)):
                        # SSO 部署里，登录框只留给本机管理员（持有本地口令的账号）。其余账号一律经企业
                        # SSO 登录：这里不校验任何口令、不计入失败次数，只提示改用 SSO。
                        self.audit(username, "session.login", "denied", details={"sso_required": True})
                        return self.respond(403, {"error": "sign in with the company SSO", "code": "sso_required"})
                    if entrance not in service.settings.zone_registry.management_ids:
                        # 管理员只从管理台入口登录：绿区、红区门户不受理账号口令，管理员的口令不在用户门户上输入。
                        self.audit(username, "session.login", "denied", details={"admin_entrance_only": True})
                        return self.respond(403, {"error": "the administrator signs in at the management console",
                                                  "code": "admin_entrance_only"})
                login_key = (self.client_ip(), username)
                now = int(time.time())
                with failed_login_lock:
                    for key, values in list(failed_logins.items()):
                        current = [timestamp for timestamp in values if timestamp > now - 300]
                        if current: failed_logins[key] = current
                        else: failed_logins.pop(key, None)
                    # 表满了、或这个地址的条目太多时淘汰最早的，不拒绝新的登录：此前表满就对新的“地址 + 用户名”
                    # 一律 429，约一万个不同的组合就能让应急管理员也登不进来。每个键仍按 5 分钟内 5 次失败限速。
                    while failed_logins and len(failed_logins) >= 10000 and login_key not in failed_logins:
                        failed_logins.pop(min(failed_logins, key=lambda key: min(failed_logins[key] or [now])), None)
                    mine = sorted((min(values or [now]), key) for key, values in failed_logins.items()
                                  if key[0] == login_key[0])
                    for _stamp, key in mine[:max(0, len(mine) - 99)]:
                        failed_logins.pop(key, None)
                    attempts = [timestamp for timestamp in failed_logins.get(login_key, []) if timestamp > now - 300]
                    failed_logins[login_key] = attempts
                if len(attempts) >= 5: raise ServiceError(429, "too many failed login attempts; retry later")
                if not hasattr(authenticator, "login"): raise ServiceError(405, "password login is unavailable")
                login_zone = human_session_zone(self.headers)
                login_audit = self.audit_payload(username, "session.login", "success")
                try: token = authenticator.login(username, str(data.get("password", "")), login_zone,
                                                  audit=login_audit)
                except AuthenticationError:
                    with failed_login_lock: failed_logins.setdefault(login_key, []).append(now)
                    raise
                with failed_login_lock: failed_logins.pop(login_key, None)
                if not getattr(authenticator, "sessions", None):
                    service.store.ensure_user(username); self.audit(username, "session.login", "success")
                if service.settings.environment == "production":
                    cookie = (f"{self.session_cookie_name()}={token}; Path=/; "
                              f"Max-Age={service.settings.session_ttl_seconds}; Secure; HttpOnly; "
                              "SameSite=Strict")
                    return self.respond(200, {"username":username, "session_zone":login_zone,
                                              "session_transport":"cookie"},
                                        {"Set-Cookie":cookie})
                return self.respond(200, {"token": token, "username": username,
                                          "session_zone": login_zone,
                                          "session_transport":"bearer"})
            # SSO 回调/跳转不经过认证门（它们本身负责建立会话）
            if (method == "GET" and path[:3] == ["v1", "auth", "sso"]
                    and len(path) == 4 and path[3] in ("login", "callback")):
                return self.handle_sso_request(path[3])

            identity = self.identity_record(); actor = identity.username
            self.enforce_service_scope(method, path, identity)

            if method == "POST" and path == ["v1", "auth", "logout"]:
                audited = False
                if hasattr(authenticator, "logout"):
                    audited = bool(authenticator.logout(
                        self.authentication_headers(),
                        audit=self.audit_payload(actor, "session.logout", "success")))
                if not audited: self.audit(actor, "session.logout", "success")
                headers = None
                if service.settings.environment == "production":
                    headers = {"Set-Cookie":
                               f"{self.session_cookie_name()}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict"}
                return self.respond(204, headers=headers)

            if method == "GET" and path == ["v1", "me"]:
                user_role = self._get_user_role(actor)
                _role = get_role(service.store, user_role) or {}
                platform_admin = _role_is_admin(service.store, user_role) or service.store.is_global_admin(actor)
                return self.respond(200, {"username": actor,
                                          "global_admin": platform_admin,
                                          "approver": _role_can_approve(service.store, user_role) or service.store.is_approver(actor),
                                          "role": user_role,
                                          "role_permissions": {
                                              "admin_pages": _role.get("admin_pages", []),
                                              "can_approve": _role.get("can_approve", False),
                                              "can_transfer": _role.get("can_transfer", True),
                                              "capabilities": _role.get("capabilities", []),
                                          },
                                          "deployment_mode":service.settings.deployment_mode,
                                          "auth_backend":service.settings.auth_backend,
                                          # 是否为审批流程里的指定审批人，且当前门户是开通的审批入口：决定是否显示“待我审批”。
                                          "approval_approver": approval_workflow.is_designated(service.store, actor) and
                                          approval_workflow.portal_allowed(service.store, self.zone(), service.settings.zone_registry),
                                          # 病毒扫描是否在扫描链里：关闭时页面顶部显示醒目提示（下载方需要知道）。
                                          "virus_scanning": service.virus_scanning_state(),
                                          # 存储空间占用达到提醒阈值时，管理台顶部显示提醒横幅：只有平台管理员拿到这一项。
                                          "storage_alert": service.storage_space() if platform_admin else None,
                                          # 封存配置改过但还没停服重新封存时，管理台顶部说明原因和要在主机上做的事（同样只给平台管理员）。
                                          "configuration_state": service.configuration_state() if platform_admin else None,
                                          # 区域目录、显示文字与门户标题都由后端下发：前端不再自带这些数据。
                                          "zones": service.effective_zones(),
                                          "labels": labels.vocabulary(),
                                          "portal_titles": labels.portal_titles(service.effective_zones())})

            # ---- F6/F7/F8：区域容器 / 托管区域 / 通道策略 / 企微工作流 CRUD ----
            actor = self.identity()
            def handle_manager_call(function, *args):
                if not service.store.is_global_admin(actor):
                    raise ServiceError(403, "platform administrator required")
                try:
                    return function(*args)
                except ManagerError as exc:
                    raise ServiceError(exc.status, exc.message) from None

            if path[:3] == ["v1", "admin", "zone-containers"]:
                if method == "GET":
                    return self.respond(200, {"containers": handle_manager_call(list_containers, service.store)})
                if method == "POST":
                    data = self.read_json()
                    container = handle_manager_call(create_container, service.store, data, actor)
                    self.audit(actor, "admin.zone_container.create", "success", details={"name": container["name"]})
                    return self.respond(201, container)
                if method == "PUT" and len(path) == 4:
                    data = self.read_json()
                    container = handle_manager_call(update_container, service.store, path[3], data, actor)
                    self.audit(actor, "admin.zone_container.update", "success", details={"name": path[2]})
                    return self.respond(200, container)
                if method == "DELETE" and len(path) == 4:
                    handle_manager_call(delete_container, service.store, path[3])
                    self.audit(actor, "admin.zone_container.delete", "success", details={"name": path[2]})
                    return self.respond(204)

            if path[:3] == ["v1", "admin", "managed-zones"]:
                if method == "GET" and len(path) == 3:
                    return self.respond(200, handle_manager_call(zone_inventory, service.store, service.settings))
                if method == "POST" and len(path) == 3:
                    data = self.read_json()
                    zone = handle_manager_call(create_zone, service.store, service.settings, data, actor)
                    self.audit(actor, "admin.zone.create", "success", details={"id": zone["id"]})
                    return self.respond(201, zone)
                if method == "PUT" and len(path) == 4:
                    data = self.read_json()
                    zone = handle_manager_call(update_zone, service.store, service.settings, path[3], data, actor)
                    self.audit(actor, "admin.zone.update", "success", details={"id": path[2]})
                    return self.respond(200, zone)
                if method == "DELETE" and len(path) == 4:
                    handle_manager_call(delete_zone, service.store, service.settings, path[3])
                    self.audit(actor, "admin.zone.delete", "success", details={"id": path[2]})
                    return self.respond(204)

            if path[:3] == ["v1", "admin", "channel-policies"]:
                if method == "GET" and len(path) == 3:
                    return self.respond(200, {"policies": handle_manager_call(list_policies, service.store)})
                if method == "POST" and len(path) == 3:
                    data = self.read_json()
                    policy = handle_manager_call(create_policy, service.store, data, actor)
                    self.audit(actor, "admin.channel_policy.create", "success", details={"id": policy["id"]})
                    return self.respond(201, policy)
                if method == "PUT" and len(path) == 4:
                    data = self.read_json()
                    policy = handle_manager_call(update_policy, service.store, int(path[3]), data, actor)
                    self.audit(actor, "admin.channel_policy.update", "success", details={"id": int(path[3])})
                    return self.respond(200, policy)
                if method == "DELETE" and len(path) == 4:
                    handle_manager_call(delete_policy, service.store, int(path[3]))
                    self.audit(actor, "admin.channel_policy.delete", "success", details={"id": int(path[3])})
                    return self.respond(204)

            if path[:3] == ["v1", "admin", "wecom-workflows"]:
                if method == "GET" and len(path) == 3:
                    return self.respond(200, {"workflows": handle_manager_call(list_wecom_workflows, service.store)})
                if method == "POST" and len(path) == 3:
                    data = self.read_json()
                    workflow = handle_manager_call(create_wecom_workflow, service.store, data, actor)
                    self.audit(actor, "admin.wecom_workflow.create", "success", details={"id": workflow["id"]})
                    return self.respond(201, workflow)
                if method == "PUT" and len(path) == 4:
                    data = self.read_json()
                    workflow = handle_manager_call(update_wecom_workflow, service.store, path[3], data, actor)
                    self.audit(actor, "admin.wecom_workflow.update", "success", details={"id": path[2]})
                    return self.respond(200, workflow)
                if method == "DELETE" and len(path) == 4:
                    handle_manager_call(delete_wecom_workflow, service.store, path[3])
                    self.audit(actor, "admin.wecom_workflow.delete", "success", details={"id": path[2]})
                    return self.respond(204)

            if path[:3] == ["v1", "admin", "content-types"]:
                if not service.store.is_global_admin(actor):
                    raise ServiceError(403, "platform administrator required")
                if method == "GET" and len(path) == 3:
                    built_in = [{"media_type": media, "extension": ext, "label": media, "builtin": True}
                                for _, media, ext in BUILTIN_SIGN_LIST]
                    return self.respond(200, {"builtin": built_in,
                                             "custom": service.custom_content_types()})
                if method == "PUT" and len(path) == 3:
                    data = self.read_json()
                    raw_entries = data.get("custom_types")
                    if not isinstance(raw_entries, list):
                        raise ServiceError(400, "custom_types must be a JSON array")
                    from .types import parse_custom_types
                    try:
                        entries = parse_custom_types(json.dumps(raw_entries, ensure_ascii=False))
                    except CustomTypeError as exc:
                        raise ServiceError(400, str(exc)) from exc
                    service.set_custom_content_types(entries, actor)
                    self.audit(actor, "admin.content_types.update", "success",
                               details={"count": len(entries),
                                        "media_types": [e["media_type"] for e in entries]})
                    return self.respond(200, {"custom": entries, "updated": len(entries),
                                              "restart_required": service.settings.environment == "production"})

            if path[:3] == ["v1", "admin", "storage-config"]:
                if not service.store.is_global_admin(actor):
                    raise ServiceError(403, "platform administrator required")
                if method == "GET" and len(path) == 3:
                    settings = service.settings
                    inventory = [{"bucket_class": bucket_class,
                                  **service.payload_store.inventory(bucket_class)}
                                 for bucket_class in service.payload_store.bucket_classes()]
                    return self.respond(200, {
                        "backend": settings.storage_backend,
                        "s3_endpoint_url": settings.s3_endpoint_url,
                        "s3_bucket_prefix": settings.s3_bucket_prefix,
                        "s3_region": settings.s3_region,
                        "s3_access_key_file": settings.s3_access_key_file or "",
                        "s3_secret_file": settings.s3_secret_file or "",
                        "archive_enabled": settings.s3_archive_enabled,
                        "inventory": inventory,
                        # 磁盘空间、占用比例与提醒阈值：存储管理页的“存储空间”卡片。
                        "space": service.storage_space(),
                    })
                if method == "PUT" and len(path) == 3:
                    data = self.read_json()
                    backend = str(data.get("storage_backend", "local")).strip().lower()
                    if backend not in ("local", "s3"):
                        raise ServiceError(400, "storage_backend must be local or s3")
                    endpoint = str(data.get("s3_endpoint_url", "")).strip()
                    prefix = str(data.get("s3_bucket_prefix", "sfss")).strip() or "sfss"
                    region = str(data.get("s3_region", "us-east-1")).strip() or "us-east-1"
                    key_file = str(data.get("s3_access_key_file", "")).strip()
                    secret_file = str(data.get("s3_secret_file", "")).strip()
                    if backend == "s3":
                        if not endpoint.startswith(("http://", "https://")):
                            raise ServiceError(400, "S3 endpoint must be http(s)://")
                        if not key_file or not secret_file:
                            raise ServiceError(400, "S3 backend requires access key and secret file paths")
                    restart_required = service.settings.environment == "production"
                    service.store.transaction_audited(          # 六项一次写完，连同审计记录（此前逐项提交、审计在最后）
                        service.store.config_statements([("storage_backend", backend), ("s3_endpoint_url", endpoint),
                                                         ("s3_bucket_prefix", prefix), ("s3_region", region),
                                                         ("s3_access_key_file", key_file), ("s3_secret_file", secret_file)], actor),
                        audit=self.audit_payload(actor, "admin.storage_config.update", "success",
                                                 details={"backend": backend, "prefix": prefix}))
                    return self.respond(200, {"restart_required": restart_required,
                                              "backend": backend, "prefix": prefix})

            if path == ["v1", "admin", "storage-alert"] and method == "PUT":
                return self._handle_storage_alert(service, actor)

            if method == "GET" and path == ["v1", "admin", "overview"]:
                if not service.store.is_global_admin(actor):
                    raise ServiceError(403, "platform administrator required")
                inbound_enabled = service.workflow_enabled("inbound")
                outbound_enabled = service.workflow_enabled("outbound")
                counts = {
                    "users": service.store.one("SELECT COUNT(*) AS value FROM users")["value"],
                    "objects": service.store.one("SELECT ?*(SELECT COUNT(*) FROM objects)+?*(SELECT COUNT(*) FROM outbound_transfers) AS value", (int(inbound_enabled), int(outbound_enabled)))["value"],
                    "bytes": service.store.one("SELECT ?*(SELECT COALESCE(SUM(size),0) FROM objects)+?*(SELECT COALESCE(SUM(size),0) FROM outbound_transfers) AS value", (int(inbound_enabled), int(outbound_enabled)))["value"],
                    "active_uploads": service.store.one("SELECT COUNT(*) AS value FROM upload_sessions WHERE state IN ('uploading','completing')")["value"],
                    "staged_bytes": service.store.one("SELECT COALESCE(SUM(size),0) AS value FROM upload_parts p JOIN upload_sessions s ON s.id=p.upload_id WHERE s.state IN ('uploading','completing')")["value"],
                }
                storage = service.storage_space()
                states = {row["state"]: row["count"] for row in service.store.all(
                    "SELECT state,COUNT(*) AS count FROM objects GROUP BY state"
                )} if inbound_enabled else {}
                outbound_states = {row["state"]: row["count"] for row in service.store.all(
                    "SELECT state,COUNT(*) AS count FROM outbound_transfers GROUP BY state"
                )} if outbound_enabled else {}
                users = service.store.all("""
                    SELECT u.username,u.global_admin,u.approver,u.principal_type,u.role,u.allowed_zones,u.email,u.wecom_userid,u.feishu_userid,u.notify_channel,
                           (u.enabled AND COALESCE(a.enabled,1)) AS enabled,
                           (a.username IS NOT NULL) AS local_account,
                           (SELECT COUNT(*) FROM objects o WHERE o.uploader=u.username) +
                           (SELECT COUNT(*) FROM outbound_transfers t WHERE t.uploader=u.username) AS object_count
                    FROM users u LEFT JOIN local_accounts a ON a.username=u.username
                    ORDER BY u.global_admin DESC,u.username
                """)
                objects = service.store.all(
                    "SELECT id,uploader,filename,size,media_type,state,created_at,updated_at,type_known,type_conflict,scan_detail FROM objects ORDER BY created_at DESC,id DESC LIMIT 100"
                ) if inbound_enabled else []
                outbound_objects = service.store.all(
                    "SELECT id,uploader,filename,size,media_type,state,created_at,updated_at,type_known,type_conflict,scan_detail FROM outbound_transfers ORDER BY created_at DESC,id DESC LIMIT 100"
                ) if outbound_enabled else []
                pending_approvals = service.store.all(
                    "SELECT * FROM outbound_transfers WHERE state='pending_approval' "
                    "ORDER BY created_at DESC,id DESC LIMIT 100"
                ) if outbound_enabled else []
                events = service.store.all("SELECT * FROM audit_events ORDER BY id DESC LIMIT 100")
                audit_chain = service.store.verify_audit_chain()
                self.audit(actor, "admin.overview", "success")
                return self.respond(200, {"deployment_mode":service.settings.deployment_mode,
                                          "counts": counts, "states": states, "outbound_states": outbound_states,
                                          "users": users, "objects": objects,
                                          "outbound_objects": outbound_objects,
                                          "pending_approvals": [outbound_view(service, row) for row in pending_approvals],
                                          "events": events, "audit_chain": audit_chain,
                                          "storage": storage,
                                          "queue": service.queue.health() if hasattr(service.queue, "health") else {}})

            if path == ["v1", "admin", "clamav", "database"] and method == "POST":
                if not service.store.is_global_admin(actor):
                    raise ServiceError(403, "platform administrator required")
                if self.headers.get("X-SFSS-CSRF") != "1":
                    raise ServiceError(403, "signature upload requires CSRF header")
                from .signature_updater import upload as updater_upload, DATABASE_NAMES, MAX_DATABASE_BYTES
                name = self.headers.get("X-Database-Name", "")
                if name not in DATABASE_NAMES:
                    raise ServiceError(400, "select main.cvd, daily.cvd or bytecode.cvd")
                try:
                    size = int(self.headers.get("Content-Length", "0"))
                except ValueError as exc:
                    raise ServiceError(400, "invalid database content length") from exc
                if not 512 <= size <= MAX_DATABASE_BYTES:
                    raise ServiceError(413, "official database size must be between 512 bytes and 512 MiB")
                if hasattr(self, "connection"):
                    self.connection.settimeout(min(30, service.settings.request_io_timeout_seconds))
                try:
                    result = updater_upload(self.rfile, name, size)
                except (OSError, ValueError) as exc:
                    self._force_close = True
                    raise ServiceError(503, "database upload failed: " + str(exc)[:500]) from exc
                if not result.get("accepted"):
                    raise ServiceError(result.get("http_status", 400), result.get("error", "database upload rejected"))
                self._body_consumed = True
                update = result["update"]
                self.audit(actor, "admin.clamav.upload", "accepted", details={
                    "database_name": name, "size": size, "sha256": update.get("sha256"), "job_id": update.get("job_id")})
                return self.respond(202, {"update": update})

            if path == ["v1", "admin", "clamav"] and method in ("GET", "POST"):
                if not service.store.is_global_admin(actor):
                    raise ServiceError(403, "platform administrator required")
                if method == "POST" and self.headers.get("X-SFSS-CSRF") != "1":
                    raise ServiceError(403, "signature update requires CSRF header")
                from .signature_updater import request as updater_request
                try:
                    update = updater_request("start" if method == "POST" else "status")
                except (OSError, ValueError) as exc:
                    if method == "POST":
                        raise ServiceError(503, "signature updater unavailable") from exc
                    update = {"available": False, "status": "idle", "job_id": None, "log": "",
                              "started_at": None, "finished_at": None, "error": "signature updater unavailable"}
                version = {"status": "unavailable", "engine_version": None, "database_version": None,
                           "database_date": None, "detail": "ClamAV version unavailable"}
                try:
                    host = service.store.get_config("clamav_host", service.settings.clamav_host)
                    port = int(service.store.get_config("clamav_port", str(service.settings.clamav_port)))
                    with socket.create_connection((host, port), timeout=3) as scanner:
                        scanner.sendall(b"nVERSION\n")
                        response = bytearray()
                        deadline = time.monotonic() + 3
                        while len(response) < 1024:
                            scanner.settimeout(max(0.01, deadline - time.monotonic()))
                            chunk = scanner.recv(1024 - len(response))
                            if not chunk:
                                break
                            response.extend(chunk)
                            if b"\n" in chunk or b"\0" in chunk:
                                break
                            if time.monotonic() >= deadline:
                                raise ValueError("incomplete VERSION response")
                        detail = bytes(response).decode("ascii").strip("\0\n\r ")
                        parts = detail.removeprefix("ClamAV ").split("/", 2)
                        if not detail.startswith("ClamAV ") or len(parts) != 3 or not parts[1].isdigit():
                            raise ValueError("invalid VERSION response")
                        import re
                        if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-a-zA-Z0-9.]*)", parts[0]):
                            raise ValueError("invalid engine version")
                        time.strptime(parts[2], "%a %b %d %H:%M:%S %Y")
                        version = {"status": "ok", "engine_version": parts[0],
                                   "database_version": parts[1] if len(parts) > 1 else None,
                                   "database_date": parts[2] if len(parts) > 2 else None, "detail": detail}
                except (OSError, ValueError, UnicodeError):
                    pass
                self.audit(actor, "admin.clamav.update" if method == "POST" else "admin.clamav.read", "success")
                return self.respond(202 if method == "POST" else 200,
                                    {"update": update, "version": version,
                                     "reload_interval_seconds": 30})

            if method == "GET" and path == ["v1", "admin", "config"]:
                if not service.store.is_global_admin(actor):
                    raise ServiceError(403, "platform administrator required")
                from .scanner_policy import read_max_files
                try:
                    current_max_files = read_max_files(service.settings.clamav_config_file)
                except (OSError, ValueError):
                    current_max_files = None
                pending_max_files = service.store.get_config("clamav_max_files", "")
                self.audit(actor, "admin.config.read", "success")
                return self.respond(200, {
                    "environment": service.settings.environment,
                    # 部署是否允许在管理台关闭病毒扫描：决定“扫描器组合”里去掉 ClamAV 的选项是否可选。
                    "allow_clamav_disable": service.settings.allow_clamav_disable,
                    "retention_hours": int(service.store.get_config("retention_seconds", str(service.settings.retention_seconds))) // 3600,
                    "max_upload_mb": int(service.store.get_config("max_upload_bytes", str(service.settings.max_upload_bytes))) // (1024 * 1024),
                    "multipart_chunk_mb": int(service.store.get_config("multipart_chunk_bytes", str(service.settings.multipart_chunk_bytes))) // (1024 * 1024),
                    "upload_session_hours": int(service.store.get_config("upload_session_ttl_seconds", str(service.settings.upload_session_ttl_seconds))) // 3600,
                    "max_active_uploads_per_user": int(service.store.get_config("max_active_uploads_per_user", str(service.settings.max_active_uploads_per_user))),
                    "max_staged_gb_per_user": int(service.store.get_config("max_staged_bytes_per_user", str(service.settings.max_staged_bytes_per_user))) // (1024 ** 3),
                    "min_free_gb": int(service.store.get_config("min_free_bytes", str(service.settings.min_free_bytes))) // (1024 ** 3),
                    "scanners": service.store.get_config("scanners", service.settings.scanners),
                    "clamav_host": service.store.get_config("clamav_host", service.settings.clamav_host),
                    "clamav_port": int(service.store.get_config("clamav_port", str(service.settings.clamav_port))),
                    "clamav_stream_max_mb": service.settings.clamav_stream_max_bytes // (1024 * 1024),
                    "clamav_max_files_current":current_max_files,
                    "clamav_max_files":int(pending_max_files) if pending_max_files else current_max_files,
                    "clamav_policy_available":current_max_files is not None,
                    "clamav_restart_required":bool(pending_max_files and int(pending_max_files) != current_max_files),
                    "yara_rules": service.store.get_config("yara_rules", service.settings.yara_rules),
                    "service_token_max_hours": service.settings.service_token_max_ttl_seconds // 3600,
                })

            if method == "GET" and path == ["v1", "admin", "sessions"]:
                if not service.store.is_global_admin(actor):
                    raise ServiceError(403, "platform administrator required")
                now = int(time.time())
                rows = service.store.all(
                    "SELECT s.username,s.auth_backend,s.zone,s.created_at,s.expires_at,s.last_seen_at "
                    "FROM auth_sessions s JOIN users u ON u.username=s.username "
                    "WHERE s.revoked=0 AND s.expires_at>? AND s.last_seen_at>? "
                    "AND u.enabled=1 AND u.principal_type='human' "
                    "ORDER BY s.last_seen_at DESC,s.created_at DESC LIMIT 500",
                    (now, now - service.settings.session_idle_seconds),
                )
                self.audit(actor, "admin.session.list", "success", details={"count":len(rows)})
                return self.respond(200, {"sessions":rows, "absolute_ttl_seconds":service.settings.session_ttl_seconds,
                                          "idle_ttl_seconds":service.settings.session_idle_seconds,
                                          "max_per_user":service.settings.max_sessions_per_user})

            if method == "POST" and len(path) == 5 and path[:3] == ["v1", "admin", "users"] and path[4] == "revoke-sessions":
                if not service.store.is_global_admin(actor):
                    raise ServiceError(403, "platform administrator required")
                username = path[3]
                principal = service.store.one(
                    "SELECT principal_type FROM users WHERE username=?", (username,))
                if not principal or principal["principal_type"] != "human":
                    raise ServiceError(404, "human user not found")
                data = self.read_json()
                if data.get("confirmation") != username:
                    raise ServiceError(400, "session revocation confirmation does not match username")
                revoked_count = service.store.one(
                    "SELECT COUNT(*) AS value FROM auth_sessions WHERE username=? AND revoked=0",
                    (username,))["value"]
                service.store.transaction_audited(((
                    "UPDATE auth_sessions SET revoked=1 WHERE username=? AND revoked=0", (username,)),),
                    audit=self.audit_payload(actor, "admin.session.revoke_user", "success",
                                             details={"username":username, "revoked":revoked_count}))
                return self.respond(200, {"status":"revoked", "username":username,
                                          "revoked":revoked_count})

            if method == "POST" and path == ["v1", "admin", "sessions", "revoke-all"]:
                if not service.store.is_global_admin(actor):
                    raise ServiceError(403, "platform administrator required")
                data = self.read_json()
                if data.get("confirmation") != "REVOKE ALL HUMAN SESSIONS":
                    raise ServiceError(400, "global session revocation confirmation is invalid")
                revoked_count = service.store.one(
                    "SELECT COUNT(*) AS value FROM auth_sessions WHERE revoked=0")["value"]
                service.store.transaction_audited(((
                    "UPDATE auth_sessions SET revoked=1 WHERE revoked=0", ()),),
                    audit=self.audit_payload(actor, "admin.session.revoke_all", "success",
                                             details={"revoked":revoked_count}))
                return self.respond(200, {"status":"revoked", "revoked":revoked_count})

            if method == "PUT" and path == ["v1", "admin", "config"]:
                if not service.store.is_global_admin(actor):
                    raise ServiceError(403, "platform administrator required")
                data = self.read_json()
                # 客户端常按 GET→修改→PUT 全量回显；null 值视为未提供，避免 int(None) 误伤
                data = {k: v for k, v in data.items() if v is not None}
                try:
                    retention_hours = int(data.get("retention_hours"))
                    max_upload_mb = int(data.get("max_upload_mb"))
                    multipart_chunk_mb = int(data.get("multipart_chunk_mb", 32))
                    upload_session_hours = int(data.get("upload_session_hours", 24))
                    active_uploads = int(data.get("max_active_uploads_per_user", service.store.get_config(
                        "max_active_uploads_per_user", str(service.settings.max_active_uploads_per_user))))
                    staged_gb = int(data.get("max_staged_gb_per_user", int(service.store.get_config(
                        "max_staged_bytes_per_user", str(service.settings.max_staged_bytes_per_user))) // (1024 ** 3)))
                    min_free_gb = int(data.get("min_free_gb", int(service.store.get_config(
                        "min_free_bytes", str(service.settings.min_free_bytes))) // (1024 ** 3)))
                    clamav_port = int(data.get("clamav_port", 3310))
                except (TypeError, ValueError) as exc:
                    raise ServiceError(400, "numeric configuration is invalid") from exc
                scanners = str(data.get("scanners", "")).strip()
                scanner_names = {name.strip() for name in scanners.split(",") if name.strip()}
                if not 1 <= retention_hours <= 8760 or not 1 <= max_upload_mb <= 1048576:
                    raise ServiceError(400, "retention or upload limit is out of range")
                if not 1 <= multipart_chunk_mb <= 128 or not 1 <= upload_session_hours <= 168:
                    raise ServiceError(400, "multipart chunk size or upload session lifetime is out of range")
                if not 1 <= active_uploads <= 100 or not 1 <= staged_gb <= 1048576:
                    raise ServiceError(400, "upload concurrency or staging quota is out of range")
                if not 0 <= min_free_gb <= 1048576 or (service.settings.environment == "production" and min_free_gb < 1):
                    raise ServiceError(400, "storage safety reserve is out of range")
                if staged_gb * 1024 < max_upload_mb:
                    raise ServiceError(400, "user staging quota must be at least the single-file limit")
                if not scanner_names or not scanner_names.issubset({"mock", "clamav", "yara"}):
                    raise ServiceError(400, "scanner list must contain mock, clamav, or yara")
                # 生产模式必须含 ClamAV、不得含 mock；只有部署明确允许时才能去掉 ClamAV（关闭病毒扫描）。
                scanner_policy = required_scanner_errors(service.settings, scanners)
                if scanner_policy:
                    raise ServiceError(400, scanner_policy[0])
                if "clamav" in scanner_names and max_upload_mb * 1024 * 1024 > service.settings.clamav_stream_max_bytes:
                    raise ServiceError(400, "upload limit exceeds declared ClamAV StreamMaxLength")
                if not 1 <= clamav_port <= 65535:
                    raise ServiceError(400, "invalid ClamAV port")
                clamav_host = str(data.get("clamav_host", "127.0.0.1")).strip()
                yara_rules = str(data.get("yara_rules", "")).strip()
                if "clamav" in scanner_names and not clamav_host:
                    raise ServiceError(400, "ClamAV host is required")
                if "yara" in scanner_names and not yara_rules:
                    raise ServiceError(400, "YARA rules path is required")
                if "yara" in scanner_names and not Path(yara_rules).is_absolute():
                    raise ServiceError(400, "YARA rules path must be absolute")
                new_scanners = build_scanners(scanners, clamav_host, clamav_port, yara_rules,
                                              clamav_scan_timeout=service.settings.clamav_scan_timeout_seconds)
                if service.settings.environment == "production":
                    unhealthy = [result for result in (scanner.health() for scanner in new_scanners)
                                 if result.status != "clean"]
                    if unhealthy:
                        raise ServiceError(503, "scanner configuration health check failed")
                values = {
                    "retention_seconds": str(retention_hours * 3600),
                    "max_upload_bytes": str(max_upload_mb * 1024 * 1024), "scanners": scanners,
                    "multipart_chunk_bytes": str(multipart_chunk_mb * 1024 * 1024),
                    "upload_session_ttl_seconds": str(upload_session_hours * 3600),
                    "max_active_uploads_per_user": str(active_uploads),
                    "max_staged_bytes_per_user": str(staged_gb * 1024 ** 3),
                    "min_free_bytes": str(min_free_gb * 1024 ** 3),
                    "clamav_host": clamav_host, "clamav_port": str(clamav_port), "yara_rules": yara_rules,
                }
                clamav_restart_required = False
                if "clamav_max_files" in data:
                    from .scanner_policy import read_max_files, validate_max_files
                    try:
                        requested_max_files = validate_max_files(data["clamav_max_files"])
                    except ValueError as exc:
                        raise ServiceError(400, str(exc)) from exc
                    try:
                        current_max_files = read_max_files(service.settings.clamav_config_file)
                    except (OSError, ValueError) as exc:
                        raise ServiceError(503, "deployed ClamAV policy is unavailable; file-count changes were not saved") from exc
                    values["clamav_max_files"] = str(requested_max_files)
                    clamav_restart_required = requested_max_files != current_max_files
                projected = {row["key"]:row["value"] for row in service.settings.sealed_configuration(service.store)}
                projected.update(values)
                observed_fingerprint = service.settings.configuration_fingerprint(
                    ({"key":key, "value":value} for key, value in sorted(projected.items())))
                accepted = (service.settings.environment != "production" or
                            observed_fingerprint == service.settings.expected_config_sha256)
                response_status = "updated" if accepted and not clamav_restart_required else "staged"
                updated_at = int(time.time())
                statements = tuple((
                    "INSERT INTO system_config(key,value,updated_at,updated_by) VALUES(?,?,?,?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at,updated_by=excluded.updated_by",
                    (key, value, updated_at, actor),
                ) for key, value in values.items())
                service.store.transaction_audited(
                    statements, audit=self.audit_payload(
                        actor, "admin.config.update", "success",
                        details={"keys":sorted(values), "scanners":scanners, "configuration_status":response_status,
                                 "observed_sha256":observed_fingerprint}))
                service.scanners = new_scanners
                return self.respond(200, {"status":response_status,
                                          "configuration_accepted":accepted,
                                          "observed_sha256":observed_fingerprint,
                                          "restart_required":not accepted,
                                          "clamav_restart_required":clamav_restart_required,
                                          "clamav_policy_status":"pending_restart" if clamav_restart_required else "unchanged"})

            if method == "POST" and path == ["v1", "admin", "service-identities"]:
                if not service.store.is_global_admin(actor): raise ServiceError(403, "platform administrator required")
                data = self.read_json(); username = str(data.get("username", "")).strip()
                if (not username or len(username) > 64 or
                        not username.replace("-", "").replace("_", "").replace(".", "").isalnum()):
                    raise ServiceError(400, "invalid service identity username")
                if service.store.one("SELECT username FROM users WHERE username=?", (username,)):
                    raise ServiceError(409, "principal already exists")
                service.store.transaction_audited(((
                    "INSERT INTO users(username,global_admin,principal_type,enabled) VALUES(?,0,'service',1)",
                    (username,)),), audit=self.audit_payload(
                        actor, "admin.service_identity.create", "success", details={"username":username}))
                return self.respond(201, {"username":username, "principal_type":"service", "enabled":True})

            if method == "PUT" and len(path) == 4 and path[:3] == ["v1", "admin", "service-identities"]:
                if not service.store.is_global_admin(actor): raise ServiceError(403, "platform administrator required")
                principal = service.store.one("SELECT principal_type FROM users WHERE username=?", (path[3],))
                if not principal or principal["principal_type"] != "service":
                    raise ServiceError(404, "service identity not found")
                data = self.read_json()
                if not isinstance(data.get("enabled"), bool): raise ServiceError(400, "enabled must be boolean")
                statements = [("UPDATE users SET enabled=? WHERE username=?",
                               (int(data["enabled"]), path[3]))]
                if not data["enabled"]:
                    statements.extend((
                        ("UPDATE service_tokens SET revoked=1 WHERE username=?", (path[3],)),
                        ("UPDATE auth_sessions SET revoked=1 WHERE username=?", (path[3],)),
                    ))
                service.store.transaction_audited(
                    statements, audit=self.audit_payload(
                        actor, "admin.service_identity.update", "success",
                        details={"username":path[3], "enabled":data["enabled"]}))
                return self.respond(200, {"status":"updated"})

            if method == "POST" and path == ["v1", "admin", "users"]:
                if not service.store.is_global_admin(actor) or not isinstance(authenticator, LocalAuthenticator):
                    raise ServiceError(403, "local platform administrator required")
                if self._local_passwords_managed_on_host():
                    # 人员账号由企业 SSO 首次登录时自动创建；应急管理员只能在主机上用 sfss-admin 设置。
                    raise ServiceError(403, "local accounts are created by the company SSO; the emergency administrator "
                                            "is set up on the host with sfss-admin init-admin")
                data = self.read_json(); username = str(data.get("username", "")).strip(); password = str(data.get("password", ""))
                if not username or len(username) > 64 or not username.replace("-", "").replace("_", "").isalnum():
                    raise ServiceError(400, "invalid username")
                if len(password) < 8: raise ServiceError(400, "password must contain at least 8 characters")
                if "global_admin" in data and not isinstance(data["global_admin"], bool):
                    raise ServiceError(400, "global_admin must be boolean")
                if service.store.one("SELECT username FROM users WHERE username=?", (username,)):
                    raise ServiceError(409, "user already exists")
                try:
                    authenticator.mutate_account(
                        username, password=password, global_admin=bool(data.get("global_admin", False)),
                        create=True, audit=self.audit_payload(
                            actor, "admin.user.create", "success",
                            details={"username":username,
                                     "global_admin":bool(data.get("global_admin", False))}))
                except ValueError as exc: raise ServiceError(400, str(exc)) from exc
                service.store.execute("UPDATE users SET role=? WHERE username=?",
                        (str(data.get("role", "user")).strip() or "user", username))
                return self.respond(201, {"username": username, "role": str(data.get("role", "user"))})

            if method == "PUT" and len(path) == 4 and path[:3] == ["v1", "admin", "users"]:
                if not service.store.is_global_admin(actor) or not isinstance(authenticator, LocalAuthenticator):
                    raise ServiceError(403, "local platform administrator required")
                username = path[3]; data = self.read_json()
                # LEFT JOIN：SSO 部署里人员账号由身份服务自动创建，没有本地口令记录，也必须能管理角色与状态。
                account = service.store.one(
                    "SELECT u.global_admin,COALESCE(a.enabled,1) AS enabled FROM users u "
                    "LEFT JOIN local_accounts a ON a.username=u.username WHERE u.username=?", (username,))
                if not account: raise ServiceError(404, "user not found")
                if username == actor and (data.get("enabled") is False or data.get("global_admin") is False):
                    raise ServiceError(409, "cannot disable or demote the current administrator")
                on_host = self._local_passwords_managed_on_host()
                if on_host and "password" in data:
                    raise ServiceError(403, "passwords are set or reset on the host with sfss-admin init-admin")
                # 角色变更：role 优先于 global_admin 布尔值
                role = str(data.get("role", "")).strip()
                if role:
                    # 角色定义存在数据库里（前端经 /v1/admin/roles 动态渲染），按库校验。
                    # 此前这里导入一个早已不存在的 ROLES 常量，角色变更一律以 ImportError 变成 500。
                    if not get_role(service.store, role):
                        raise ServiceError(400, f"invalid role: {role}")
                    if on_host and self._is_emergency_administrator(username) and role != "admin":
                        raise ServiceError(403, "the emergency administrator is managed on the host with sfss-admin")
                    # 按角色的权限判定，不按角色名：admin_pages 含 "*" 的自定义角色同样就是平台管理员，
                    # 此前只拦了名字叫 admin 的那一个。
                    administrator = _role_is_admin(service.store, role)
                    if on_host and administrator and not self._may_hold_administrator_role(username):
                        raise ServiceError(403, "single sign-on accounts cannot be platform administrators; the administrator "
                                                "is the local account set up on the host with sfss-admin init-admin")
                    # 角色变更与审计记录在同一个事务里（此前先提交、再单独写审计）
                    service.store.transaction_audited([(
                        "UPDATE users SET role=?, global_admin=?, approver=? WHERE username=?",
                        (role, 1 if administrator else 0,
                         1 if _role_can_approve(service.store, role) else 0,
                         username))], audit=self.audit_payload(actor, "admin.user.role", "success", object_id=username,
                                                              details={"role": role}))
                    updated = service.store.one(
                        "SELECT username, role, global_admin, approver, enabled FROM users WHERE username=?",
                        (username,))
                    return self.respond(200, dict(updated))
                if "email" in data:
                    # 邮箱用于审批等通知；经 SSO 登录的账号会在下次登录时被身份源的邮箱覆盖。
                    email = str(data["email"]).strip()
                    local, sep, domain = email.partition("@")
                    if email and not (sep and local and "." in domain and len(email) <= 254
                                      and all(ord(character) > 32 for character in email)):
                        raise ServiceError(400, "invalid email address")
                    # 邮箱变了：发到旧邮箱的处理链接随之作废（同一个事务）
                    previous_email = (service.store.one("SELECT email FROM users WHERE username=?", (username,)) or {}).get("email") or ""
                    statements = [("UPDATE users SET email=? WHERE username=?", (email, username)),
                                  approval_workflow.decision_revocation(username, ["email"]) if email != previous_email else None]
                    service.store.transaction_audited([statement for statement in statements if statement],
                        audit=self.audit_payload(actor, "admin.user.update", "success", object_id=username,
                                                 details={"username": username, "changed": ["email"]}))
                    data = {key: value for key, value in data.items() if key != "email"}
                    if not data: return self.respond(200, {"status": "updated"})
                notify_keys = {key: data[key] for key in ("wecom_userid", "feishu_userid", "notify_channel") if key in data}
                if notify_keys:
                    try:
                        clean = approval_workflow.validate_notify_profile(service.store, username, notify_keys)
                    except approval_workflow.WorkflowError as exc:
                        raise ServiceError(400, "; ".join(exc.errors)) from exc
                    assignments = ", ".join(f"{column}=?" for column in clean)
                    # 企业微信 / 飞书的地址变了（改掉、清除、换绑）：送到旧地址的决定卡片随之作废（同一个事务）。
                    # 只改“通知方式”或原样保存不动它们。
                    current = approval_workflow.notify_profile(service.store, username)
                    moved = [channel for channel in ("wecom", "feishu")
                             if f"{channel}_userid" in clean and clean[f"{channel}_userid"] != current[f"{channel}_userid"]]
                    statements = [(f"UPDATE users SET {assignments} WHERE username=?", (*clean.values(), username)),
                                  approval_workflow.decision_revocation(username, moved)]
                    service.store.transaction_audited([statement for statement in statements if statement],
                        audit=self.audit_payload(actor, "admin.user.update", "success", object_id=username,
                                                 details={"username": username, "changed": sorted(clean),
                                                          **({"decision_cards_revoked_for": moved} if moved else {})}))
                    data = {key: value for key, value in data.items() if key not in notify_keys}
                    if not data: return self.respond(200, {"status": "updated"})
                allowed = {"password", "enabled", "global_admin"}
                if not data or not set(data).issubset(allowed):
                    raise ServiceError(400, "local account update contains unsupported fields")
                if "enabled" in data and not isinstance(data["enabled"], bool):
                    raise ServiceError(400, "enabled must be boolean")
                if "global_admin" in data and not isinstance(data["global_admin"], bool):
                    raise ServiceError(400, "global_admin must be boolean")
                if on_host and self._is_emergency_administrator(username) and (
                        data.get("enabled") is False or data.get("global_admin") is False):
                    raise ServiceError(403, "the emergency administrator is managed on the host with sfss-admin")
                if on_host and data.get("global_admin") is True and not self._may_hold_administrator_role(username):
                    raise ServiceError(403, "single sign-on accounts cannot be platform administrators; the administrator "
                                            "is the local account set up on the host with sfss-admin init-admin")
                try:
                    authenticator.mutate_account(
                        username, password=(str(data["password"]) if "password" in data else None),
                        enabled=data.get("enabled"), global_admin=data.get("global_admin"),
                        audit=self.audit_payload(actor, "admin.user.update", "success",
                                                 details={"username":username,
                                                          "changed":sorted(data.keys())}))
                except ValueError as exc: raise ServiceError(400, str(exc)) from exc
                return self.respond(200, {"status": "updated"})

            if path[:3] == ["v1", "admin", "roles"]:
                return self._handle_admin_roles(method, path)
            if method == "DELETE" and len(path) == 4 and path[:3] == ["v1", "admin", "users"]:
                return self._handle_user_delete(path[3])
            if method == "DELETE" and len(path) == 5 and path[:3] == ["v1", "admin", "users"] and path[4] == "sso-binding":
                return self._handle_user_sso_binding_reset(path[3])
            if method == "POST" and len(path) == 5 and path[:3] == ["v1", "admin", "users"] and path[4] == "im-binding":
                # 为一个账号生成企业微信的账号绑定码：发给本人后，他在自己的企业微信里给审批机器人发“绑定 <码>”即完成绑定。
                # 飞书按账号邮箱定位，不需要绑定码：对飞书这里返回 400 并说明原因。
                if not service.store.is_global_admin(actor): raise ServiceError(403, "platform administrator required")
                username = path[3]
                if not service.store.one("SELECT 1 AS ok FROM users WHERE username=?", (username,)):
                    raise ServiceError(404, "user not found")
                channel = str((self.read_json() or {}).get("channel", "")).strip()
                try:
                    binding = approval_workflow.create_binding(service.store, username, channel)
                except approval_workflow.WorkflowError as exc:
                    raise ServiceError(400, "; ".join(exc.errors)) from exc
                self.audit(actor, "approval.im.binding_created", "success", object_id=username,
                           details={"channel": channel, "expires_at": binding["expires_at"]})
                return self.respond(201, binding)

            if method == "PUT" and len(path) == 5 and path[:3] == ["v1", "admin", "users"] and path[4] == "approver":
                if not service.store.is_global_admin(actor): raise ServiceError(403, "platform administrator required")
                username = path[3]; data = self.read_json()
                if not isinstance(data.get("approver"), bool): raise ServiceError(400, "approver must be boolean")
                account = service.store.one("SELECT principal_type,enabled FROM users WHERE username=?", (username,))
                if not account: raise ServiceError(404, "user not found")
                if account["principal_type"] != "human":
                    raise ServiceError(409, "the platform approver role belongs to a human identity")
                service.store.execute_audited(
                    "UPDATE users SET approver=? WHERE username=?",
                    (int(data["approver"]), username),
                    error="user disappeared during approver grant",
                    audit=self.audit_payload(actor, "admin.user.approver", "success",
                                             details={"username":username, "approver":data["approver"]}))
                return self.respond(200, {"username":username, "approver":data["approver"]})

            if method == "GET" and path == ["v1", "admin", "service-tokens"]:
                if not service.store.is_global_admin(actor): raise ServiceError(403, "platform administrator required")
                rows = service.store.all("SELECT * FROM service_tokens ORDER BY created_at DESC,id DESC LIMIT 500")
                self.audit(actor, "admin.service_token.list", "success", details={"count":len(rows)})
                return self.respond(200, {"tokens":[public_service_token(row) for row in rows]})

            if method == "POST" and path == ["v1", "admin", "service-tokens"]:
                if not service.store.is_global_admin(actor): raise ServiceError(403, "platform administrator required")
                data = self.read_json(); username = str(data.get("username", "")).strip()
                zone = str(data.get("zone", "")).strip()
                label = str(data.get("label", "")).strip()[:100]
                permissions = data.get("permissions", [])
                maximum_token_hours = service.settings.service_token_max_ttl_seconds // 3600
                try: expires_hours = int(data.get("expires_hours", min(720, maximum_token_hours)))
                except (TypeError, ValueError) as exc: raise ServiceError(400, "invalid token lifetime") from exc
                if not label or not 1 <= expires_hours <= maximum_token_hours or not isinstance(permissions, list):
                    raise ServiceError(400, "label, permissions, or token lifetime is invalid")
                if not service.store.one("SELECT username FROM users WHERE username=?", (username,)):
                    raise ServiceError(404, "service identity user not found")
                principal = service.store.one("SELECT principal_type,enabled FROM users WHERE username=?", (username,))
                if principal["principal_type"] != "service" or not principal["enabled"]:
                    raise ServiceError(409, "token owner must be an enabled service identity")
                normalized = set(str(value) for value in permissions)
                # 区域能力来自部署的区域注册表：数据区只能签发其能力范围内的令牌。
                zone_caps = service.settings.zone_registry.capabilities_of(zone)
                deployed_permissions = ({"inbound_upload", "inbound_download"}
                                        if service.settings.deployment_mode == "inbound" else
                                        {"outbound_upload", "outbound_download"}
                                        if service.settings.deployment_mode == "outbound" else
                                        {"inbound_upload", "inbound_download", "outbound_upload", "outbound_download"})
                if not zone_caps or not normalized or not normalized.issubset(zone_caps):
                    raise ServiceError(400, "service token permissions do not match its zone")
                if not normalized.issubset(deployed_permissions):
                    raise ServiceError(400, "service token scope belongs to a workflow not deployed here")
                raw, record = ServiceTokens(service.store,
                                            data_zones=service.settings.zone_registry.data_ids).issue(
                    label=label, username=username, zone=zone,
                    permissions=normalized, expires_at=int(time.time()) + expires_hours * 3600, created_by=actor,
                    audit=self.audit_payload(actor, "admin.service_token.create", "success",
                                             details={"username":username, "zone":zone,
                                                      "permissions":sorted(normalized),
                                                      "expires_hours":expires_hours}),
                )
                response = public_service_token(record); response["token"] = raw
                return self.respond(201, response)

            if method == "DELETE" and len(path) == 4 and path[:3] == ["v1", "admin", "service-tokens"]:
                if not service.store.is_global_admin(actor): raise ServiceError(403, "platform administrator required")
                record = service.store.one("SELECT * FROM service_tokens WHERE id=?", (path[3],))
                if not record: raise ServiceError(404, "service token not found")
                service.store.execute_audited(
                    "UPDATE service_tokens SET revoked=1 WHERE id=?", (path[3],),
                    error="service token disappeared during revocation",
                     audit=self.audit_payload(actor, "admin.service_token.revoke", "success",
                                              details={"token_id":path[3]}))
                return self.respond(204)

            if method == "POST" and len(path) == 5 and path[:3] == ["v1", "admin", "objects"]:
                if not service.store.is_global_admin(actor): raise ServiceError(403, "platform administrator required")
                object_id, action = path[3], path[4]
                if action == "rescan": service.rescan(object_id)
                elif action == "expire": service.expire_object(object_id)
                else: raise ServiceError(404, "unknown object action")
                obj = service.get_object(object_id)
                self.audit(actor, f"admin.object.{action}", "success", object_id=object_id)
                return self.respond(202 if action == "rescan" else 200, public_object(obj))

            if method == "POST" and len(path) == 5 and path[:3] == ["v1", "admin", "outbound"]:
                if not service.store.is_global_admin(actor): raise ServiceError(403, "platform administrator required")
                transfer_id, action = path[3], path[4]
                if action == "rescan": service.rescan_outbound(transfer_id)
                elif action == "expire": service.expire_outbound(transfer_id)
                else: raise ServiceError(404, "unknown outbound action")
                transfer = service.get_outbound(transfer_id)
                self.audit(actor, f"admin.outbound.{action}", "success", object_id=transfer_id)
                return self.respond(202 if action == "rescan" else 200, outbound_view(service, transfer))

            if (method == "GET" and len(path) == 5 and path[:3] == ["v1", "admin", "outbound"]
                    and path[4] == "preview"):
                # Bounded approval evidence: approvers see a type-aware summary
                # of the isolated payload, never the full file. Management
                # gateway only (the boundary check above), audited, and the
                # response must never be cached by an intermediary.
                transfer_id = path[3]
                preview = service.outbound_preview(transfer_id, actor)
                self.audit(actor, "outbound.preview", "success", transfer_id,
                           {"kind": preview["kind"], "state": preview["state"]})
                return self.respond(200, preview, {"Cache-Control": "no-store"})


            if method == "GET" and path == ["v1", "objects"]:
                limit, cursor = self.list_parameters()
                is_admin = service.store.is_global_admin(actor)
                parameters = []
                if self.zone_has("inbound_download"):
                    where = "state='released' AND (uploader=? OR ?)"
                    parameters = [actor, int(is_admin)]
                elif is_admin:
                    where = "1=1"
                else:
                    where = "uploader=?"
                    parameters = [actor]
                rows, next_cursor = self.paged_rows("objects", where, parameters, limit, cursor)
                self.audit(actor, "object.list", "success", details={"count":len(rows)})
                return self.respond(200, {"objects": [public_object(row) for row in rows],
                                         "next_cursor": next_cursor})

            if method == "POST" and path == ["v1", "objects"]:
                if service.settings.environment == "production":
                    raise ServiceError(405, "direct uploads are disabled in production; use multipart upload sessions")
                if not self.zone_has("inbound_upload"):
                    raise ServiceError(403, "uploads are accepted only from a zone with inbound_upload capability")
                self.reject_admin_transfer(actor, "inbound_upload")
                service.require_source_ip("inbound", self.client_ip())
                filename = self.headers.get("X-Filename", "")
                if not service._valid_filename(filename):
                    raise ServiceError(400, "valid X-Filename header required")
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError as exc:
                    raise ServiceError(400, "invalid Content-Length") from exc
                obj = service.upload(
                    filename, self.rfile, length, actor,
                    audit=self.audit_payload(actor, "object.upload", "accepted",
                                             details={"filename":filename, "size":length}))
                self._body_consumed = True
                return self.respond(202, public_object(obj), {"Location": f"/v1/objects/{obj['id']}"})

            if method == "POST" and len(path) == 4 and path[:2] == ["v1", "objects"] and path[3] == "cancel-scan":
                service.cancel_scan(path[2], actor)
                obj = service.get_object(path[2])
                self.audit(actor, "scan.cancelled", "success", object_id=path[2])
                return self.respond(200, public_object(obj))

            if method == "GET" and len(path) == 3 and path[:2] == ["v1", "objects"]:
                obj = service.get_object(path[2])
                if obj["uploader"] != actor and not service.store.is_global_admin(actor):
                    raise ServiceError(404, "object not found")
                if self.zone_has("inbound_download") and obj["state"] != "released":
                    raise ServiceError(404, "object not found")
                self.audit(actor, "object.read_metadata", "success", path[2])
                return self.respond(200, public_object(obj))

            if method in {"GET", "HEAD"} and len(path) == 4 and path[:2] == ["v1", "objects"] and path[3] == "download":
                if not self.zone_has("inbound_download"):
                    raise ServiceError(403, "downloads are served only to a zone with inbound_download capability")
                self.reject_admin_transfer(actor, "inbound_download")
                obj = service.object_for_download(path[2], actor)
                source = service.payload_file(obj["storage_path"], size=obj["size"])
                # 审计在第一个字节发出去之前落盘：此前发完才记，客户端拿到数据后立刻断开连接，这次下载就没有归属于他的记录
                def started(record=obj, action="object.download"):
                    self.audit(actor, action, "success", path[2],
                               {"sha256": record["sha256"], "size": record["size"], "range": self.headers.get("Range")})
                if not self.respond_download(obj, source, method, storage=obj["storage_path"], on_start=started): return
                return

            if method == "POST" and len(path) == 4 and path[:2] == ["v1", "outbound"] and path[3] == "cancel-scan":
                service.cancel_scan(path[2], actor)
                transfer = service.get_outbound(path[2])
                self.audit(actor, "scan.cancelled", "success", object_id=path[2])
                return self.respond(200, outbound_view(service, transfer))

            if method == "GET" and len(path) == 3 and path[:2] == ["v1", "outbound"]:
                transfer_id = path[2]
                transfer = service.store.one(
                    "SELECT * FROM outbound_transfers WHERE id=?", (transfer_id,))
                if not transfer:
                    raise ServiceError(404, "outbound transfer not found")
                is_management = service.settings.zone_registry.is_management(self.gateway_role())
                if is_management:
                    if not (service.store.is_global_admin(actor) or service.store.is_approver(actor)):
                        raise ServiceError(403, "outbound management permission required")
                elif self.zone_has("outbound_download"):
                    if transfer["uploader"] != actor or transfer["state"] != "released_to_green":
                        raise ServiceError(404, "outbound transfer not found")
                elif self.zone_has("outbound_upload"):
                    if transfer["uploader"] != actor:
                        raise ServiceError(404, "outbound transfer not found")
                elif transfer["uploader"] != actor and not (
                        service.store.is_global_admin(actor) or service.store.is_approver(actor)):
                    raise ServiceError(404, "outbound transfer not found")
                self.audit(actor, "outbound.read_metadata", "success", transfer_id)
                return self.respond(200, outbound_view(service, transfer))

            if method == "GET" and path == ["v1", "outbound"]:
                limit, cursor = self.list_parameters()
                is_admin = service.store.is_global_admin(actor)
                sees_all = is_admin or service.store.is_approver(actor)
                parameters = []
                if self.zone_has("outbound_download"):
                    # 接收区门户是个人空间：已批准放行只对提交人可见；
                    # 管理员/审批员通过管理控制台查看全部。
                    where = "state='released_to_green' AND uploader=?"
                    parameters = [actor]
                elif sees_all:
                    where = "1=1"
                else:
                    where = "uploader=?"
                    parameters = [actor]
                rows, next_cursor = self.paged_rows(
                    "outbound_transfers", where, parameters, limit, cursor)
                self.audit(actor, "outbound.list", "success", details={"count":len(rows)})
                return self.respond(200, {"transfers": [outbound_view(service, row) for row in rows],
                                         "next_cursor": next_cursor})

            if method == "POST" and path == ["v1", "outbound"]:
                if service.settings.environment == "production":
                    raise ServiceError(405, "direct uploads are disabled in production; use multipart upload sessions")
                if not self.zone_has("outbound_upload"):
                    raise ServiceError(403, "outbound uploads are accepted only from a zone with outbound_upload capability")
                self.reject_admin_transfer(actor, "outbound_upload")
                service.require_source_ip("outbound", self.client_ip())
                filename = self.headers.get("X-Filename", "")
                if not service._valid_filename(filename): raise ServiceError(400, "valid X-Filename header required")
                try: length = int(self.headers.get("Content-Length", "0"))
                except ValueError as exc: raise ServiceError(400, "invalid Content-Length") from exc
                supersedes = (parse_qs(urlparse(self.path).query).get("supersedes") or [""])[0]
                transfer = service.upload_outbound(
                    filename, self.rfile, length, actor,
                    audit=self.audit_payload(actor, "outbound.upload", "accepted",
                                             details={"filename":filename, "size":length}),
                    supersedes=supersedes or None)
                self._body_consumed = True
                return self.respond(202, outbound_view(service, transfer))

            if method == "POST" and len(path) == 4 and path[:2] == ["v1", "outbound"] and path[3] == "decision":
                data = self.read_json()
                if not isinstance(data.get("approved"), bool): raise ServiceError(400, "approved must be boolean")
                self.require_approval_portal()
                transfer = service.decide_outbound(path[2], data["approved"], str(data.get("comment", ""))[:1000], actor,
                                                   via_data_zone=service.settings.zone_registry.is_data(self.zone()))
                self.audit(actor, "outbound.approval.decision", "approved" if data["approved"] else "rejected", path[2])
                return self.respond(200, outbound_view(service, transfer))

            if method in {"GET", "HEAD"} and len(path) == 4 and path[:2] == ["v1", "outbound"] and path[3] == "download":
                if not self.zone_has("outbound_download"):
                    raise ServiceError(403, "outbound downloads are served only to a zone with outbound_download capability")
                self.reject_admin_transfer(actor, "outbound_download")
                transfer = service.outbound_for_download(path[2], actor)
                source = service.payload_file(transfer["storage_path"], size=transfer["size"])
                def started(record=transfer, action="outbound.download"):      # 审计在第一个字节发出之前落盘（同传入的下载）
                    self.audit(actor, action, "success", path[2],
                               {"sha256":record["sha256"],"size":record["size"],"range":self.headers.get("Range")})
                if not self.respond_download(transfer, source, method, storage=transfer["storage_path"], on_start=started): return
                return

            if method == "POST" and path == ["v1", "uploads"]:
                data = self.read_json(); direction = str(data.get("direction", ""))
                allowed_sources = service.settings.zone_registry.zones_with(direction + "_upload") \
                    if direction in {"inbound", "outbound"} else frozenset()
                if not allowed_sources or self.zone() not in allowed_sources:
                    raise ServiceError(403, "upload session is not allowed from this zone")
                self.reject_admin_transfer(actor, direction + "_upload")
                self.require_service_permission(identity, "inbound_upload" if direction == "inbound" else "outbound_upload")
                service.require_source_ip(direction, self.client_ip())
                try: total_size = int(data.get("total_size", 0))
                except (TypeError, ValueError) as exc: raise ServiceError(400, "invalid total_size") from exc
                session = service.create_upload_session(direction, str(data.get("filename", "")),
                                                        total_size, actor, data.get("expected_sha256"),
                                                        supersedes=data.get("supersedes"), purpose=data.get("purpose"),
                                                        audit=self.audit_payload(
                                                            actor, "upload.session.create", "success",
                                                            details={"direction":direction,
                                                                     "filename":str(data.get("filename", "")),
                                                                     "size":total_size}))
                return self.respond(201, public_upload(session), {"Location": f"/v1/uploads/{session['id']}"})

            if method == "GET" and len(path) == 3 and path[:2] == ["v1", "uploads"]:
                session = service.get_upload_session(path[2], actor)
                expected = service.settings.zone_registry.zones_with(session["direction"] + "_upload")
                if service.settings.zone_registry.is_data(self.zone()) and self.zone() not in expected:
                    raise ServiceError(403, "upload session is not visible from this zone")
                self.audit(actor, "upload.session.read", "success", path[2],
                           {"direction":session["direction"], "state":session["state"]})
                return self.respond(200, public_upload(session))

            if method == "DELETE" and len(path) == 3 and path[:2] == ["v1", "uploads"]:
                session = service.get_upload_session(path[2], actor)
                expected = service.settings.zone_registry.zones_with(session["direction"] + "_upload")
                if service.settings.zone_registry.is_data(self.zone()) and self.zone() not in expected:
                    raise ServiceError(403, "upload cancellation is not allowed from this zone")
                service.cancel_upload_session(path[2], actor)
                self.audit(actor, "upload.session.cancel", "success", path[2],
                           {"direction": session["direction"]})
                return self.respond(204)

            if method == "PUT" and len(path) == 5 and path[:2] == ["v1", "uploads"] and path[3] == "parts":
                session = service.get_upload_session(path[2], actor)
                if self.zone() not in service.settings.zone_registry.zones_with(session["direction"] + "_upload"):
                    raise ServiceError(403, "upload part is not allowed from this zone")
                self.reject_admin_transfer(actor, session["direction"] + "_upload")
                service.require_source_ip(session["direction"], self.client_ip())
                try: part_number = int(path[4]); length = int(self.headers.get("Content-Length", "0"))
                except ValueError as exc: raise ServiceError(400, "invalid part number or Content-Length") from exc
                part = service.put_upload_part(path[2], part_number, self.rfile, length,
                                               self.headers.get("X-Part-SHA256", ""), actor,
                                               audit=self.audit_payload(
                                                   actor, "upload.part.complete", "success",
                                                   path[2],
                                                   {"part_number":part_number, "size":length}))
                self._body_consumed = True
                return self.respond(200, part)

            if method == "POST" and len(path) == 4 and path[:2] == ["v1", "uploads"] and path[3] == "complete":
                session = service.get_upload_session(path[2], actor)
                if self.zone() not in service.settings.zone_registry.zones_with(session["direction"] + "_upload"):
                    raise ServiceError(403, "upload completion is not allowed from this zone")
                self.reject_admin_transfer(actor, session["direction"] + "_upload")
                service.require_source_ip(session["direction"], self.client_ip())
                record = service.complete_upload_session(path[2], actor)
                self.audit(actor, "upload.session.complete", "success", record["id"],
                           {"upload_id": path[2], "direction": session["direction"], "sha256": record["sha256"]})
                return self.respond(202, public_object(record) if session["direction"] == "inbound" else outbound_view(service, record))

            if method == "GET" and path == ["v1", "admin", "outbound-policy"]:
                if not service.store.is_global_admin(actor): raise ServiceError(403, "platform administrator required")
                policy = service.outbound_policy(); policy["allowed_classifications"] = json.loads(policy["allowed_classifications"])
                policy["local_approval_allowed"] = service.settings.allow_local_approval
                self.audit(actor, "outbound.policy.read", "success")
                return self.respond(200, policy)

            if method == "PUT" and path == ["v1", "admin", "outbound-policy"]:
                if not service.store.is_global_admin(actor): raise ServiceError(403, "platform administrator required")
                policy = service.set_outbound_policy(
                    self.read_json(), actor,
                    audit=self.audit_payload(actor, "outbound.policy.update", "success"))
                policy["allowed_classifications"] = json.loads(policy["allowed_classifications"])
                policy["local_approval_allowed"] = service.settings.allow_local_approval
                return self.respond(200, policy)

            if method == "GET" and path == ["v1", "admin", "network-policy"]:
                if not service.store.is_global_admin(actor): raise ServiceError(403, "platform administrator required")
                policy = service.network_policy()
                policy["inbound_upload_cidrs"] = json.loads(policy["inbound_upload_cidrs"])
                policy["outbound_upload_cidrs"] = json.loads(policy["outbound_upload_cidrs"])
                self.audit(actor, "platform.network_policy.read", "success")
                return self.respond(200, policy)

            if method == "PUT" and path == ["v1", "admin", "network-policy"]:
                if not service.store.is_global_admin(actor): raise ServiceError(403, "platform administrator required")
                policy = service.set_network_policy(
                    self.read_json(), actor,
                    audit=self.audit_payload(actor, "platform.network_policy.update", "success"))
                policy["inbound_upload_cidrs"] = json.loads(policy["inbound_upload_cidrs"])
                policy["outbound_upload_cidrs"] = json.loads(policy["outbound_upload_cidrs"])
                return self.respond(200, policy)

            if method == "GET" and path == ["v1", "admin", "access-policy"]:
                # 网络访问白名单（管理台与统一入口的来源网段）只读：记录在数据库里，只能在主机上以 root
                # 执行 stack.sh set-access-policy 修改。这里刻意不提供 PUT/POST——网页没有任何写入途径。
                if not service.store.is_global_admin(actor): raise ServiceError(403, "platform administrator required")
                self.audit(actor, "platform.access_policy.read", "success")
                return self.respond(200, service.access_policy)

            if method == "GET" and path == ["v1", "approvals", "pending"]:
                # 页面待办：当前级别的审批人里有这个人的、仍在审批中的申请。只有开通为审批入口的区域门户可以读。
                self.require_approval_portal()
                pending = approval_workflow.pending_for(service.store, actor)
                self.audit(actor, "approval.pending.list", "success", details={"count": len(pending)})
                return self.respond(200, {"requests": pending})

            if (method == "GET" and len(path) == 5 and path[:3] == ["v1", "approvals", "pending"]
                    and path[4] == "evidence"):
                # 审批人点开待办里的一份申请：文件类型与结构摘要（只有“形状”，不含内容）。与待办列表同一组
                # 网关白名单路径；不可缓存。
                self.require_approval_portal()
                evidence = service.approval_evidence(path[3], actor)
                self.audit(actor, "approval.pending.evidence", "success", path[3], {"facts": len(evidence["facts"])})
                return self.respond(200, evidence, {"Cache-Control": "no-store"})

            if method in {"GET", "PUT"} and path == ["v1", "admin", "approval-workflow"]:
                # 审批流程的定义：平台管理员在管理台配置，存在数据库里。
                if not service.store.is_global_admin(actor): raise ServiceError(403, "platform administrator required")
                if method == "GET":
                    self.audit(actor, "admin.approval_workflow.read", "success")
                    return self.respond(200, {"workflow": approval_workflow.definition(
                        service.store, service.settings.zone_registry),
                                              "delivery_problems": approval_workflow.delivery_problems(service.store),
                                              "password_file_present": service.smtp_password_present(),
                                              "connector": service.connector_status()})
                try:
                    data = self.read_json()
                    if isinstance(data, dict) and "portals" not in data:
                        # 提交里没有审批入口这一项（浏览器里缓存的旧页面）：保持现有设置，不悄悄改回默认值。
                        data["portals"] = approval_workflow.portals(service.store, service.settings.zone_registry)
                    clean = approval_workflow.validate(data, service.settings.zone_registry)
                    approval_workflow.check_approvers(service.store, clean)
                    before = approval_workflow.definition(service.store, service.settings.zone_registry)["channels"]
                    after = clean["channels"]
                    if ((after["wecom"] and not before["wecom"]) or (after["feishu"] and not before["feishu"]) or
                            (after["decision_url"] and not before["decision_url"])):
                        # 新启用即时通讯通知或处理页：连接器链路必须先配好（地址、证书、密钥），否则通知一条也发不出去。
                        # 已经启用的渠道不挡住其它修改——链路后来配坏时管理员仍要能改流程。
                        problems = service.connector_status()["errors"]
                        if problems:
                            raise ServiceError(400, "审批连接器没有配置好，不能启用即时通讯通知或处理页地址：" + "；".join(problems))
                except approval_workflow.WorkflowError as exc:
                    raise ServiceError(400, "; ".join(exc.errors)) from exc
                workflow = approval_workflow.save(service.store, clean, actor, service.settings.zone_registry, audit=self.audit_payload(
                    actor, "admin.approval_workflow.update", "success",
                    details={"enabled": clean["enabled"], "levels": len(clean["levels"]), "email_notify": clean["email"]["notify"],
                             "wecom_notify": clean["channels"]["wecom"], "feishu_notify": clean["channels"]["feishu"],
                             "portals": clean["portals"]}))
                return self.respond(200, {"workflow": workflow})

            if method in {"GET", "PUT"} and path == ["v1", "admin", "sensitive-keywords"]:
                # 敏感内容关键词：平台管理员维护，审批通知里“敏感内容”一行按它和内置规则检查。只有计数与行号离开隔离区。
                if not service.store.is_global_admin(actor): raise ServiceError(403, "platform administrator required")
                if method == "GET":
                    self.audit(actor, "admin.sensitive_keywords.read", "success")
                else:
                    try:
                        service.set_sensitive_keywords(
                            (self.read_json() or {}).get("keywords"), actor,
                            audit=self.audit_payload(actor, "admin.sensitive_keywords.updated", "success"))
                    except sensitive.KeywordError as exc:
                        raise ServiceError(400, str(exc)) from exc
                # 读取与保存返回同一个形状；说明用的数字都来自这里，前端不写死
                return self.respond(200, {"keywords": service.sensitive_keywords(), "builtin": sensitive.builtin_rules(),
                                          "scan_limit": structure.human_size(sensitive.SCAN_BYTES),
                                          "limits": {"keywords": sensitive.MAX_KEYWORDS,
                                                     "min_length": sensitive.MIN_KEYWORD_LENGTH,
                                                     "max_length": sensitive.MAX_KEYWORD_LENGTH}})

            if method == "GET" and path == ["v1", "admin", "approval-requests"]:
                if not service.store.is_global_admin(actor): raise ServiceError(403, "platform administrator required")
                rows = service.store.all("SELECT t.id, t.filename, t.uploader, t.state, t.created_at, t.approval_expires_at, "
                                         "r.state AS request_state, r.current_level FROM approval_requests r "
                                         "JOIN outbound_transfers t ON t.id=r.id ORDER BY t.created_at DESC LIMIT 200")
                self.audit(actor, "admin.approval_requests.read", "success", details={"count": len(rows)})
                return self.respond(200, {"requests": [
                    {**dict(row), "approval": service.approval_view(row["id"])} for row in rows]})

            if method == "GET" and path == ["v1", "admin", "effective-policy"]:
                # 按实际配置算出的通道策略：区域总览与通道策略页只渲染这份结果。
                if not service.store.is_global_admin(actor): raise ServiceError(403, "platform administrator required")
                self.audit(actor, "platform.effective_policy.read", "success")
                return self.respond(200, service.effective_policy())

            if method == "PUT" and len(path) == 4 and path[:3] == ["v1", "admin", "zones"]:
                zone = service.set_zone_display_name(path[3], self.read_json().get("display_name"), actor,
                                                     audit=self.audit_payload(actor, "admin.zone.rename", "success"))
                return self.respond(200, zone)

            if method == "GET" and path == ["v1", "admin", "audit"]:
                return self._handle_admin_audit(service, actor)

            raise ServiceError(404, "route not found")

        def handle_method(self, method):
            self._body_consumed = False
            self._force_close = False
            self._request_method = method
            # Per-request caches must never survive into the next request on a
            # kept-alive connection: the gateway's upstream pool reuses core
            # connections across users, tokens, and zone entrances, so a stale
            # identity here would authenticate the wrong principal and reuse a
            # foreign request id in the audit chain.
            self._identity = None
            self._request_id = None
            connection = getattr(self, "connection", None)
            if connection is not None:
                connection.settimeout(service.settings.request_io_timeout_seconds)
            try:
                self.validate_request_framing()
                if method not in {"GET", "POST", "PUT", "DELETE", "HEAD"}:
                    raise ServiceError(405, "method not allowed")
                self.dispatch(method)
            except AuthenticationError as exc:
                self.audit("anonymous", "request.authenticate", "denied", details={"reason": str(exc)})
                self.respond(401, {"error": "authentication failed"}, {"WWW-Authenticate": "Bearer"})
            except ServiceError as exc:
                actor = "unknown"
                try: actor = authenticator.authenticate(self.authentication_headers()).username
                except Exception: pass
                pieces = [unquote(piece) for piece in urlparse(self.path).path.split("/") if piece]
                object_id = pieces[2] if len(pieces) >= 3 and pieces[:2] in (["v1", "objects"], ["v1", "outbound"]) else None
                self.audit(actor, "request.denied", "denied", object_id=object_id,
                           details={"method": method, "status": exc.status, "reason": str(exc)})
                self.respond(exc.status, {"error": str(exc)})
            except (TimeoutError, socket.timeout):
                self.close_connection = True
                try:
                    self.audit("unknown", "request.timeout", "error",
                               details={"method": method})
                    self.respond(408, {"error": "request timed out"}, {"Connection": "close"})
                except Exception:
                    pass
            except Exception as exc:
                self.audit("unknown", "request.error", "error", details={"error": type(exc).__name__})
                self.respond(500, {"error": "internal server error"})
            finally:
                try: declared_body = int(self.headers.get("Content-Length", "0")) > 0
                except ValueError: declared_body = True
                if declared_body and not self._body_consumed:
                    # Never parse a subsequent keep-alive request after an unread body.
                    self.close_connection = True

        def do_GET(self): self.handle_method("GET")
        def do_POST(self): self.handle_method("POST")
        def do_PUT(self): self.handle_method("PUT")
        def do_PATCH(self): self.handle_method("PATCH")
        def do_DELETE(self): self.handle_method("DELETE")
        def do_HEAD(self): self.handle_method("HEAD")

    return Handler


def create_runtime(settings: Settings):
    settings.validate()
    if settings.environment == "production":
        _validate_production_data_tree(settings.data_dir)
    settings.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    settings.data_dir.chmod(0o700)
    store = Store(settings.data_dir / "sfss.db")
    rebuild_registry(store, settings)
    _validate_deployment_database_scope(settings, store)
    fingerprint = settings.configuration_fingerprint(settings.sealed_configuration(store))
    if settings.environment == "production" and fingerprint != settings.expected_config_sha256:
        raise ValueError(f"production configuration fingerprint mismatch; observed {fingerprint}")
    bootstrap_admins = {name.strip() for name in settings.bootstrap_admins.split(",") if name.strip()}
    revoked = store.one(
        "SELECT COUNT(*) AS value FROM auth_sessions WHERE revoked=0 AND auth_backend!=?",
        (settings.auth_backend,))["value"]
    if revoked:
        store.transaction_audited(((
            "UPDATE auth_sessions SET revoked=1 WHERE revoked=0 AND auth_backend!=?",
            (settings.auth_backend,)),), audit={
                "request_id":"startup-auth-backend-revoke", "actor":"system",
                "action":"session.backend_mismatch_revoked", "object_id":None,
                "outcome":"success", "source_zone":"startup", "remote_addr":"local",
                "details":{"revoked":revoked, "required_backend":settings.auth_backend}})
    if settings.environment == "production":
        revoked_zones = store.one(
            "SELECT COUNT(*) AS value FROM auth_sessions WHERE revoked=0 "
            "AND zone NOT IN ('green','red','admin')")["value"]
        if revoked_zones:
            store.transaction_audited(((
                "UPDATE auth_sessions SET revoked=1 WHERE revoked=0 "
                "AND zone NOT IN ('green','red','admin')", ()),), audit={
                    "request_id":"startup-session-zone-revoke", "actor":"system",
                    "action":"session.unbound_revoked", "object_id":None,
                    "outcome":"success", "source_zone":"startup", "remote_addr":"local",
                    "details":{"revoked":revoked_zones}})
        unsafe_token = store.one(
            "SELECT id FROM service_tokens WHERE revoked=0 AND expires_at>? "
            "AND (expires_at<=created_at OR expires_at-created_at>?) LIMIT 1",
            (int(time.time()), settings.service_token_max_ttl_seconds),
        )
        if unsafe_token:
            raise ValueError("unsafe production identity database: active service token lifetime exceeds policy")
    if settings.environment == "production" and store.one(
        "SELECT id FROM outbound_policy WHERE enabled=1 AND approval_provider='local' LIMIT 1"
    ):
        raise ValueError("unsafe persisted production policy: enabled local outbound approval")
    if store.one("SELECT id FROM outbound_policy WHERE enabled=1 AND approval_provider='wecom' LIMIT 1"):
        relay_errors = settings.approval_relay_errors()
        if relay_errors:
            raise ValueError("unsafe persisted approval relay configuration: " + "; ".join(relay_errors))
    if settings.auth_backend == "local":
        for item in settings.dev_users.split(","):
            username = item.partition(":")[0].strip()
            if username:
                store.ensure_user(username, global_admin=(username in bootstrap_admins),
                                  role=("admin" if username in bootstrap_admins else None))
    else:
        for username in bootstrap_admins:
            store.ensure_user(username, global_admin=True, role="admin")
    scanners = build_scanners(
        store.get_config("scanners", settings.scanners),
        store.get_config("clamav_host", settings.clamav_host),
        int(store.get_config("clamav_port", str(settings.clamav_port))),
        store.get_config("yara_rules", settings.yara_rules),
        clamav_scan_timeout=settings.clamav_scan_timeout_seconds,
    )
    if settings.environment == "production":
        for scanner in scanners:
            if scanner.name == "yara":
                try: observed = trusted_artifact_sha256(scanner.rules_path, "persisted YARA rules")
                except ValueError as exc: raise ValueError(str(exc)) from exc
                if not hmac.compare_digest(observed, settings.yara_rules_sha256):
                    raise ValueError("persisted YARA rules SHA-256 does not match accepted policy")
    scanner_policy = required_scanner_errors(settings, store.get_config("scanners", settings.scanners))
    if scanner_policy:
        # 数据库里保存的扫描器组合不再被部署允许（例如主机收回了“可关闭病毒扫描”的授权）：拒绝启动，不悄悄沿用。
        raise ValueError("unsafe persisted production scanner configuration: " + "; ".join(scanner_policy))
    persisted_max_upload = int(store.get_config("max_upload_bytes", str(settings.max_upload_bytes)))
    if any(scanner.name == "clamav" for scanner in scanners) and persisted_max_upload > settings.clamav_stream_max_bytes:
        raise ValueError("persisted upload limit exceeds declared ClamAV StreamMaxLength")
    if settings.environment == "production":
        unhealthy = [result for result in (scanner.health() for scanner in scanners) if result.status != "clean"]
        if unhealthy:
            raise ValueError("production scanner dependency is unavailable: " +
                             ", ".join(f"{result.scanner}={result.detail}" for result in unhealthy))
    allowed_kinds = ({"scan_object"} if settings.deployment_mode == "inbound" else
                     {"scan_outbound"} if settings.deployment_mode == "outbound" else
                     {"scan_object", "scan_outbound"})
    queue = SQLiteJobQueue(store, settings.job_workers, settings.job_lease_seconds,
                           settings.job_max_attempts, allowed_kinds=allowed_kinds)
    service = SFSSService(settings, store, scanners, queue)
    return service


def _validate_deployment_database_scope(settings: Settings, store: Store):
    # combined 仅限开发评估；bidirectional 是显式接受统一故障域的单核心生产模式。
    # 两者都同时承载双向工作流，不存在“另一半工作流的记录”可拒绝。
    if settings.deployment_mode in {"combined", "bidirectional"}:
        return
    if settings.deployment_mode == "inbound":
        checks = (
            ("SELECT 1 FROM outbound_transfers LIMIT 1", "outbound transfer records"),
            ("SELECT 1 FROM outbound_policy LIMIT 1", "outbound policy"),
            ("SELECT 1 FROM upload_sessions WHERE direction='outbound' LIMIT 1", "outbound upload sessions"),
            ("SELECT 1 FROM scan_jobs WHERE kind='scan_outbound' LIMIT 1", "outbound scan jobs"),
            ("SELECT 1 FROM service_tokens WHERE permissions LIKE '%outbound_%' LIMIT 1", "outbound service tokens"),
        )
    else:
        checks = (
            ("SELECT 1 FROM objects LIMIT 1", "inbound object records"),
            ("SELECT 1 FROM upload_sessions WHERE direction='inbound' LIMIT 1", "inbound upload sessions"),
            ("SELECT 1 FROM scan_jobs WHERE kind='scan_object' LIMIT 1", "inbound scan jobs"),
            ("SELECT 1 FROM service_tokens WHERE permissions LIKE '%inbound_%' LIMIT 1", "inbound service tokens"),
        )
    for query, label in checks:
        if store.one(query):
            raise ValueError(f"deployment database scope violation: {label} exist in {settings.deployment_mode} system")


def _validate_production_data_tree(root: Path):
    try: root_metadata = os.lstat(root)
    except FileNotFoundError as exc:
        raise ValueError("production data directory must be initialized offline before startup") from exc
    if not stat.S_ISDIR(root_metadata.st_mode) or stat.S_ISLNK(root_metadata.st_mode):
        raise ValueError("production data directory must be a real directory, not a link")
    if stat.S_IMODE(root_metadata.st_mode) != 0o700:
        raise ValueError("production data directory permissions must be exactly 0700")
    database = root / "sfss.db"
    try: database_metadata = os.lstat(database)
    except FileNotFoundError as exc:
        raise ValueError("production database must be initialized offline before startup") from exc
    if (not stat.S_ISREG(database_metadata.st_mode) or stat.S_ISLNK(database_metadata.st_mode) or
            stat.S_IMODE(database_metadata.st_mode) != 0o600):
        raise ValueError("production database must be a mode-0600 regular non-link file")
    for path in root.rglob("*"):
        metadata = os.lstat(path)
        if stat.S_ISLNK(metadata.st_mode) or not (stat.S_ISDIR(metadata.st_mode) or
                                                 stat.S_ISREG(metadata.st_mode)):
            raise ValueError(f"production data tree contains an unsupported entry: {path}")
        if stat.S_IMODE(metadata.st_mode) & 0o077:
            raise ValueError(f"production data tree permissions drifted: {path}")


def validate_bind_host(settings: Settings, host: str):
    if settings.environment != "production": return
    try: address = ipaddress.ip_address(host)
    except ValueError as exc: raise ValueError("production SFSS bind host must be a literal loopback address") from exc
    if not address.is_loopback:
        raise ValueError("production SFSS bind host must be loopback; expose only the blue mTLS gateway")


def validate_listener(settings: Settings, host, unix_socket):
    if unix_socket:
        path = Path(unix_socket)
        if not path.is_absolute(): raise ValueError("SFSS Unix socket path must be absolute")
        expected_parent = (Path("/run/sfss") if settings.deployment_mode in {"combined", "bidirectional"} else
                           Path(f"/run/sfss-{settings.deployment_mode}"))
        if settings.environment == "production" and path.parent != expected_parent:
            raise ValueError(f"production SFSS Unix socket must be directly under {expected_parent}")
        return
    selected_host = host or "127.0.0.1"
    if settings.environment == "production":
        raise ValueError("production SFSS must use --unix-socket; TCP listeners are forbidden")
    validate_bind_host(settings, selected_host)


AUDIT_FILTER_COLUMNS = {"action": "action", "actor": "actor", "outcome": "outcome", "zone": "source_zone", "object": "object_id"}
AUDIT_EXPORT_LIMIT = 50000           # 一次导出的上限；超过就请调用方缩小范围，不悄悄截断
AUDIT_CSV_COLUMNS = (("编号", "id"), ("时间（UTC）", "time_utc"), ("纪元秒", "timestamp"), ("操作者", "actor"),
                     ("动作", "action"), ("结果", "outcome"), ("区域", "source_zone"), ("对象", "object_id"),
                     ("来源地址", "remote_addr"), ("请求编号", "request_id"), ("详情", "details"))


def audit_csv(rows) -> str:
    """审计事件的 CSV：第一行是表头，开头带 BOM（表格软件靠它认出 UTF-8）。

    以 = + - @ 或制表符开头的单元格前面加一个单引号：账号、文件名这类内容来自用户输入，原样放进表格软件可能被当成
    公式执行（CSV 注入）。详情一列原样输出它存着的 JSON。
    """
    def safe(value):
        text = "" if value is None else str(value)
        return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text
    buffer = io.StringIO()
    buffer.write("\ufeff")
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow([title for title, _ in AUDIT_CSV_COLUMNS])
    for row in rows:
        record = dict(row)
        record["time_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(record["timestamp"])))
        writer.writerow([safe(record.get(key)) for _, key in AUDIT_CSV_COLUMNS])
    return buffer.getvalue()


def record_lifecycle(service, event: str, **extra) -> None:
    """核心启动、停止时在审计日志里记一条 platform.started / platform.stopped（2026-12-21 起）。

    停服、启动此前没有任何记录留在系统里；配合主机命令 fingerprint 写的 platform.configuration.resealed，
    管理台上能看出“几点停的、几点起来的、起来的时候配置是不是已接受”。记不下来也不影响启动或停止本身。
    """
    try:
        try:
            problems = service.runtime_acceptance_errors()
            fingerprint = service.settings.configuration_fingerprint(
                service.settings.sealed_configuration(service.store))
        except Exception as exc:
            problems, fingerprint = [f"unavailable: {type(exc).__name__}"], ""
        service.store.audit(
            request_id=f"{event}-{time.time_ns()}", actor="system", action=f"platform.{event}",
            object_id=None, outcome="success",
            source_zone="startup" if event == "started" else "shutdown", remote_addr="local",
            details={"release_id": service.settings.release_id, "deployment_mode": service.settings.deployment_mode,
                     "python": platform.python_version(), "auth_backend": service.settings.auth_backend,
                     "scanners": [scanner.name for scanner in service.scanners],
                     "configuration": {"accepted": not problems, "sha256": fingerprint, "problems": problems},
                     **extra})
    except Exception as exc:              # 审计表写不进去：照常启动 / 停止，把原因打到日志里
        print(f"audit event platform.{event} could not be written: {type(exc).__name__}: {exc}", flush=True)


def shutdown_handler(server, stop_event, on_shutdown=None):
    def handle(signum, _frame):
        if on_shutdown:
            try: on_shutdown(signum)
            except Exception: pass
        stop_event.set()
        # BaseServer.shutdown must be called from a different thread than
        # serve_forever. Keep the signal handler itself non-blocking.
        threading.Thread(target=server.shutdown, name=f"sfss-shutdown-{signum}", daemon=True).start()
    return handle


def main():
    parser = argparse.ArgumentParser(description="SFSS foundation API")
    listeners = parser.add_mutually_exclusive_group()
    listeners.add_argument("--host")
    listeners.add_argument("--unix-socket")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    settings = Settings.from_env()
    validate_listener(settings, args.host, args.unix_socket)
    try: runtime_lock = acquire_runtime_lock(settings.data_dir)
    except OperationError as exc: raise SystemExit(str(exc))
    try: service = create_runtime(settings)
    except Exception:
        runtime_lock.close(); raise
    permission_stats = service.harden_existing_storage_permissions()
    if permission_stats["invalid"]:
        runtime_lock.close()
        raise SystemExit("storage integrity validation failed during startup")
    handlers = ({"scan_object":service.scan_object} if settings.deployment_mode == "inbound" else
                {"scan_outbound":service.scan_outbound} if settings.deployment_mode == "outbound" else
                {"scan_object":service.scan_object, "scan_outbound":service.scan_outbound})
    service.queue.start(handlers, service.fail_scan_job)
    service.recover_interrupted_jobs()
    try: service.run_maintenance()
    except Exception as exc: service.last_maintenance_error = type(exc).__name__

    maintenance_stop = threading.Event()

    def maintenance_worker():
        interval = max(5, settings.maintenance_interval_seconds)
        while not maintenance_stop.wait(interval):
            try: service.run_maintenance()
            except Exception as exc: service.last_maintenance_error = type(exc).__name__

    threading.Thread(target=maintenance_worker, name="sfss-maintenance", daemon=True).start()
    handler_type = make_handler(service, build_authenticator(settings, service.store))
    if args.unix_socket:
        socket_path = Path(args.unix_socket); prepare_unix_socket(socket_path)
        server = ThreadingUnixHTTPServer(str(socket_path), handler_type,
                                         max_request_workers=settings.max_request_workers)
        listener_description = f"unix:{socket_path}"
    else:
        selected_host = args.host or "127.0.0.1"
        server = BoundedThreadingHTTPServer((selected_host, args.port), handler_type,
                                            max_request_workers=settings.max_request_workers)
        listener_description = f"http://{selected_host}:{args.port}"
    record_lifecycle(service, "started", listener=listener_description)
    handler = shutdown_handler(server, maintenance_stop,
                               lambda signum: record_lifecycle(service, "stopped", signal=signum))
    previous_sigterm = signal.signal(signal.SIGTERM, handler)
    previous_sigint = signal.signal(signal.SIGINT, handler)
    print(f"SFSS listening on {listener_description}; auth={settings.auth_backend}; scanners={','.join(s.name for s in service.scanners)}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        maintenance_stop.set()
        server.server_close()
        if hasattr(service.queue, "stop"): service.queue.stop()
        runtime_lock.close()
        signal.signal(signal.SIGTERM, previous_sigterm)
        signal.signal(signal.SIGINT, previous_sigint)


if __name__ == "__main__":
    main()

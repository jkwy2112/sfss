"""V2 生产入口：蓝区 mTLS 接入 → 受信 Unix socket → ASGI 受信上下文。

实现 docs/MULTI_ZONE_INGRESS_CONTRACT.md 的信任路径：

    浏览器/Agent → 区域网关(mTLS) → blue 验证网关证书并覆盖身份头
      → 权限保护的 Unix socket → 本模块解析 verified_certificate_identity
      → sfss.api_v2.create_app 的认证/会话/Repository

规则（全部失败关闭）：
- 网关证书身份只能来自接入层覆盖写入的 CN 头（blue 的 proxy_set_header
  恒覆盖客户端同名头）；本模块不解析、不信任任何浏览器自报区域头。
- 生产启动前置条件由 validate_ingress 强制：仅 Unix socket、期望路径、
  接入层必须声明 X-Forwarded-Proto=https。
- 身份适配器（LDAP/本地开发）在验证口令并映射 external_subject 之后才
  允许调用 sessions.issue_authenticated_human；绝不接受浏览器自报主体。
"""
from __future__ import annotations

import re
import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Protocol, Tuple

IDENTITY_HEADER = "X-SFSS-Gateway-CN"
PRODUCTION_SOCKET_PARENT = Path("/run/sfss-v2")
CN_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
USERNAME_PATTERN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._@+-]{0,126}[A-Za-z0-9])?\Z")


class IngressRefused(Exception):
    """入口条件不满足：适配层应映射为 403/503，不带诊断细节。"""


@dataclass(frozen=True)
class IngressConfig:
    """受信入口配置：由经过启动校验的装配器创建，而非请求参数。"""

    identity_header: str = IDENTITY_HEADER
    require_forwarded_https: bool = True
    trusted_transport: bool = False  # 仅 v2_server 在 Unix socket 校验后置 True


def _header(request, name: str) -> str:
    headers = request.headers
    if hasattr(headers, "get"):
        value = headers.get(name)
        if value is None:
            value = headers.get(name.lower(), "")
        return value or ""
    return ""


def resolve_gateway_identity(request, config: IngressConfig) -> str:
    """从受信接入头解析网关证书身份；任何条件不满足即拒绝。"""
    if not config.trusted_transport:
        raise IngressRefused("ingress transport is not trusted")
    if config.require_forwarded_https and _header(request, "X-Forwarded-Proto").lower() != "https":
        raise IngressRefused("ingress did not assert HTTPS")
    identity = _header(request, config.identity_header).strip()
    if not CN_PATTERN.fullmatch(identity):
        raise IngressRefused("gateway certificate identity is missing or invalid")
    return identity


def header_gateway_resolver(config: IngressConfig):
    """create_app(resolve_gateway=...) 的生产实现。"""

    def resolver(request):
        try:
            return resolve_gateway_identity(request, config)
        except IngressRefused:
            # 契约要求 403（无受信网关身份），与 api_v2 对空身份的处理一致。
            return ""

    return resolver


def validate_ingress(socket_path: Optional[Path], environment: str,
                     tcp_listener: bool = False) -> None:
    """生产入口前置条件：失败关闭，禁止任何 TCP 监听。"""
    if environment == "production":
        if tcp_listener or socket_path is None:
            raise IngressRefused("production V2 ingress must serve a Unix socket only")
        if socket_path.parent != PRODUCTION_SOCKET_PARENT:
            raise IngressRefused(
                f"production V2 socket must live directly under {PRODUCTION_SOCKET_PARENT}")
        if not socket_path.name.endswith(".sock"):
            raise IngressRefused("production V2 socket path must end with .sock")


# ---------------------------------------------------------------------------
# 身份适配器：验证口令并映射 external_subject → 本地 principal。
# ---------------------------------------------------------------------------


class IdentityAdapter(Protocol):
    name: str

    def authenticate(self, username: str, password: str) -> Tuple[str, str]:
        """返回 (external_subject, display_name)；失败抛 IdentityRejected。"""


class IdentityRejected(Exception):
    """口令验证失败：统一 401，不区分用户不存在与口令错误。"""


class LocalIdentityAdapter:
    """开发评估用本地口令表。生产装配禁止使用（validate 时拒绝）。"""

    name = "local"

    def __init__(self, credentials: dict):
        self.credentials = dict(credentials)

    def authenticate(self, username: str, password: str) -> Tuple[str, str]:
        if not USERNAME_PATTERN.fullmatch(username or ""):
            raise IdentityRejected("invalid identity")
        expected = self.credentials.get(username)
        if expected is None or expected != password:
            raise IdentityRejected("invalid credentials")
        return username, username


class LdapIdentityAdapter:
    """真实 LDAP/AD 绑定验证：成功绑定即认证，subject 为绑定得到的用户名。

    ldap3 为可选依赖，仅 LDAP 模式加载；不得在日志或错误中回显口令。
    """

    name = "ldap"

    def __init__(self, uri: str, user_template: str = "{username}", ca_file: str = "",
                 receive_timeout: int = 10):
        self.uri = uri
        self.user_template = user_template
        self.ca_file = ca_file
        self.receive_timeout = receive_timeout

    def _bind_name(self, username: str) -> str:
        return self.user_template.format(username=username)

    def authenticate(self, username: str, password: str) -> Tuple[str, str]:
        if not USERNAME_PATTERN.fullmatch(username or "") or not password:
            raise IdentityRejected("invalid identity")
        try:
            import ldap3  # type: ignore
        except ImportError as exc:
            raise IngressRefused("ldap3 is required for the LDAP identity adapter") from None
        parsed = uri_parse(self.uri)
        use_ssl = parsed.scheme == "ldaps"
        tls = None
        if use_ssl:
            tls = ldap3.Tls(validate=ssl.CERT_REQUIRED,
                            ca_certs_file=self.ca_file or None)
        server = ldap3.Server(parsed.hostname, port=parsed.port or (636 if use_ssl else 389),
                              use_ssl=use_ssl, tls=tls, connect_timeout=self.receive_timeout)
        try:
            connection = ldap3.Connection(server, user=self._bind_name(username), password=password,
                                          auto_bind=True, receive_timeout=self.receive_timeout,
                                          client_strategy=ldap3.SAFE_SYNC)
        except Exception:
            raise IdentityRejected("invalid credentials") from None
        try:
            subject = username  # 绑定即认证；subject 采用规范化用户名
            return subject, username
        finally:
            try:
                connection.unbind()
            except Exception:
                pass


def uri_parse(uri: str):
    from urllib.parse import urlparse
    parsed = urlparse(uri)
    if parsed.scheme not in {"ldap", "ldaps"} or not parsed.hostname:
        raise IngressRefused("identity adapter requires a plain ldap:// or ldaps:// URI")
    return parsed

#!/usr/bin/env python3
"""V2 ASGI 生产启动器：PostgreSQL 仓储 + 受信入口 + Unix socket 服务。

装配链（docs/V2_INGRESS.md）：
    psycopg(DATABASE_URL, 迁移已离线应用)
      → PostgresSessions / pg_transfers.Repository
      → api_v2.create_app(resolve_gateway=受信CN头, identity_adapter=LDAP/本地)
      → uvicorn 仅 Unix socket（生产禁止 TCP）

启动失败关闭：生产要求 SFSS_ENVIRONMENT=production 时必须 --unix-socket
（位于 /run/sfss-v2 之下）、SFSS_V2_DATABASE_URL 与身份配置齐备；本地开发
可用 --host 且强制本地回环与 cookie_secure=False 由显式参数给出。
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .v2_ingress import (IDENTITY_HEADER, IngressConfig, IngressRefused,
                         LocalIdentityAdapter, LdapIdentityAdapter,
                         header_gateway_resolver, validate_ingress)


def build_identity_adapter():
    backend = os.getenv("SFSS_V2_AUTH_BACKEND", "ldap").lower().strip()
    if backend == "ldap":
        uri = os.getenv("SFSS_V2_LDAP_URI", "").strip()
        if not uri.lower().startswith(("ldap://", "ldaps://")):
            raise IngressRefused("SFSS_V2_LDAP_URI must be a plain ldap:// or ldaps:// endpoint")
        return LdapIdentityAdapter(uri,
                                   user_template=os.getenv("SFSS_V2_LDAP_USER_TEMPLATE", "{username}"),
                                   ca_file=os.getenv("SFSS_V2_LDAP_CA_FILE", ""))
    if backend == "local":
        credentials = {}
        raw = os.getenv("SFSS_V2_LOCAL_CREDENTIALS", "")
        for pair in raw.split(","):
            if ":" in pair:
                username, _, password = pair.partition(":")
                if username.strip() and password:
                    credentials[username.strip()] = password
        if not credentials:
            raise IngressRefused("local identity adapter requires SFSS_V2_LOCAL_CREDENTIALS=user:pass,...")
        return LocalIdentityAdapter(credentials)
    raise IngressRefused("SFSS_V2_AUTH_BACKEND must be ldap or local")


def build_app(database_url: str, environment: str, cookie_secure: bool):
    try:
        import psycopg  # 延迟导入：核心运行时不依赖 V2 驱动
    except ImportError as exc:
        raise IngressRefused("psycopg is required for the V2 API (install sfss[v2])") from None

    from .api_v2 import create_app
    from .pg_service_tokens import ServiceTokens
    from .pg_sessions import PostgresSessions
    from .pg_transfers import Repository

    def connect():
        return psycopg.connect(database_url)

    service_tokens = ServiceTokens(connect)

    sessions = PostgresSessions(connect,
                                ttl_seconds=int(os.getenv("SFSS_V2_SESSION_TTL_SECONDS", "3600")),
                                idle_seconds=int(os.getenv("SFSS_V2_SESSION_IDLE_SECONDS", "900")),
                                max_sessions_per_user=int(os.getenv("SFSS_V2_MAX_SESSIONS_PER_USER", "3")))
    repository = Repository(connect)
    # 本进程即受信装配方：入口条件已由 main() 的 validate_ingress 先行校验。
    resolver = header_gateway_resolver(IngressConfig(identity_header=IDENTITY_HEADER,
                                                     trusted_transport=True))
    return create_app(repository=repository, sessions=sessions,
                      resolve_gateway=resolver,
                      auth_backend=os.getenv("SFSS_V2_AUTH_BACKEND", "ldap").lower().strip() or "ldap",
                      allowed_origins=tuple(
                          value.strip() for value in os.getenv("SFSS_V2_ALLOWED_ORIGINS", "").split(",")
                          if value.strip()),
                      identity_adapter=build_identity_adapter(),
                      cookie_secure=cookie_secure,
                      service_tokens=service_tokens)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="SFSS V2 multi-zone ASGI API (trusted Unix socket ingress)")
    listener = parser.add_mutually_exclusive_group(required=True)
    listener.add_argument("--unix-socket", type=Path)
    listener.add_argument("--host")  # 仅开发评估：生产禁止 TCP
    parser.add_argument("--port", type=int, default=8100)
    args = parser.parse_args(argv)

    environment = os.getenv("SFSS_ENVIRONMENT", "development").lower().strip()
    try:
        validate_ingress(args.unix_socket, environment, tcp_listener=args.host is not None)
    except IngressRefused as exc:
        print(f"ingress refused: {exc}", file=sys.stderr)
        return 2
    database_url = os.getenv("SFSS_V2_DATABASE_URL", "").strip()
    if not database_url:
        print("ingress refused: SFSS_V2_DATABASE_URL is required", file=sys.stderr)
        return 2

    dev_listener = args.host is not None
    if dev_listener and args.host not in {"127.0.0.1", "localhost", "::1"}:
        print("ingress refused: development TCP listener must bind loopback only", file=sys.stderr)
        return 2
    cookie_secure = not dev_listener

    try:
        app = build_app(database_url, environment, cookie_secure)
    except IngressRefused as exc:
        print(f"ingress refused: {exc}", file=sys.stderr)
        return 2

    try:
        import uvicorn
    except ImportError:
        print("ingress refused: uvicorn is required for the V2 API (install sfss[v2])", file=sys.stderr)
        return 2

    old_umask = os.umask(0o077)  # socket 与任何本地文件不暴露给其他用户
    try:
        if dev_listener:
            uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
        else:
            args.unix_socket.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
            if args.unix_socket.exists():
                args.unix_socket.unlink()
            uvicorn.run(app, uds=str(args.unix_socket), log_level="warning")
    finally:
        os.umask(old_umask)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

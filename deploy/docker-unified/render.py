#!/usr/bin/env python3
"""SFSS 统一部署渲染器：区域清单（zones.env）→ compose + nginx 配置。

区域是数据，不是代码：本文件不包含任何区域名常量。网关容器、网络拓扑
（每区域一张 macvlan + 每网关一个独享内部网）与 nginx 配置全部由清单生成。
新增区域 = 修改清单 + 提供证书，无需改动本文件或任何模板。

用法：
  python3 render.py --zones zones.env --out rendered/   # 校验并渲染
  python3 render.py --zones zones.env --check           # 只做校验（退出码非 0 即不合规）
"""
from __future__ import annotations

import argparse
import ipaddress
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

# 能力档案（路由面）与信任边界类型的合法组合：档案是能力概念，不是区域名。
ZONE_KINDS = ("data", "management")
PROFILE_BY_KIND = {"data": ("data-upload", "data-download"), "management": ("management",)}
# 能力档案 → 后端区域注册表（SFSS_ZONES）能力码的映射：部署清单是唯一事实来源，
# 渲染器据此生成核心的环境片段，后端与网关路由面保持一致。
PROFILE_CAPABILITIES = {"data-upload": ("inbound_upload", "outbound_download"),
                        "data-download": ("inbound_download", "outbound_upload")}
# 与容器内固定服务名冲突的保留字（compose 服务名/networks 别名）。
RESERVED_ZONE_IDS = {"core", "blue", "clamav", "updater", "scanner", "identity", "updates"}
REQUIRED_ZONE_FIELDS = ("KIND", "PROFILE", "SUBNET", "ADDRESS", "CN")
OPTIONAL_ZONE_FIELDS = ("PORT",)
ALL_ZONE_FIELDS = REQUIRED_ZONE_FIELDS + ("NIC",) + OPTIONAL_ZONE_FIELDS
GLOBAL_FIELDS = ("SFSS_BLUE_HOSTNAME", "SFSS_CORE_SOCKET", "SFSS_CORE_DATA_DIR", "SFSS_GATEWAY_MAX_BODY", "SFSS_LOCAL_MODE")
DEFAULTS = {"SFSS_GATEWAY_MAX_BODY": "140m", "SFSS_LOCAL_MODE": "false"}

ZONE_ID_PATTERN = re.compile(r"[a-z][a-z0-9-]{0,30}\Z")
CN_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
NIC_PATTERN = re.compile(r"[a-zA-Z][a-zA-Z0-9._-]{0,14}\Z")
HOSTNAME_PATTERN = re.compile(r"[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]\Z")


class ManifestError(ValueError):
    """清单不合规：渲染必须失败关闭。"""


def parse_env(path: Path) -> dict:
    """逐字解析 env 文件：拒绝 shell 展开、引号拼接与重复键。"""
    values = {}
    for number, raw in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if not separator or not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
            raise ManifestError(f"invalid literal env line {number}")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if any(character in value for character in ("$", "`", "\x00", "\r", "\n", "\"", "'")):
            raise ManifestError(f"unsafe characters in line {number}")
        if key in values:
            raise ManifestError(f"duplicate key {key}")
        values[key] = value
    return values


def load_manifest(path: Path) -> dict:
    values = parse_env(path)
    for key in values:
        if key == "SFSS_ZONES" or key in GLOBAL_FIELDS:
            continue
        match = re.fullmatch(r"SFSS_ZONE_([A-Z0-9-]+)_([A-Z]+)", key)
        if not match:
            raise ManifestError(f"unknown setting {key}: zone fields must be SFSS_ZONE_<ID>_<FIELD>")
        if match.group(2) not in ALL_ZONE_FIELDS:
            raise ManifestError(f"unknown zone field {key} (known: {', '.join(ALL_ZONE_FIELDS)})")
    raw_zones = values.get("SFSS_ZONES", "").split()
    if not raw_zones:
        raise ManifestError("SFSS_ZONES must list at least one zone id")
    zones, seen = [], set()
    for raw in raw_zones:
        if not ZONE_ID_PATTERN.fullmatch(raw):
            raise ManifestError(f"invalid zone id {raw!r}: lowercase letters, digits and hyphen only")
        if raw in RESERVED_ZONE_IDS:
            raise ManifestError(f"zone id {raw!r} collides with a fixed service or network name")
        if raw in seen:
            raise ManifestError(f"duplicate zone id {raw}")
        seen.add(raw)
        prefix = "SFSS_ZONE_" + raw.upper() + "_"
        zone = {"id": raw}
        for field in ALL_ZONE_FIELDS:
            zone[field.lower()] = values.get(prefix + field, "")
        zones.append(zone)

    local_mode = str(values.get("SFSS_LOCAL_MODE", DEFAULTS["SFSS_LOCAL_MODE"])).lower() == "true"
    manifest = {
        "zones": zones,
        "blue_hostname": values.get("SFSS_BLUE_HOSTNAME", ""),
        "core_socket": values.get("SFSS_CORE_SOCKET", ""),
        "core_data_dir": values.get("SFSS_CORE_DATA_DIR", ""),
        "max_body": values.get("SFSS_GATEWAY_MAX_BODY", DEFAULTS["SFSS_GATEWAY_MAX_BODY"]),
        "local_mode": local_mode,
    }
    validate(manifest)
    return manifest


def validate(manifest: dict) -> None:
    """失败关闭的清单校验：所有不变量在此强制。"""
    zones = manifest["zones"]
    if not zones:
        raise ManifestError("at least one zone is required")
    if not HOSTNAME_PATTERN.fullmatch(manifest["blue_hostname"]):
        raise ManifestError("SFSS_BLUE_HOSTNAME is required and must be a hostname")
    socket = manifest["core_socket"]
    if not socket.startswith("/run/") or not socket.endswith(".sock"):
        raise ManifestError("SFSS_CORE_SOCKET must be an absolute socket path under /run/")
    data_dir = manifest["core_data_dir"]
    if not data_dir.startswith("/srv/"):
        raise ManifestError("SFSS_CORE_DATA_DIR must be an absolute path under /srv/")
    if manifest["max_body"] and not re.fullmatch(r"\d+[km]?\Z", manifest["max_body"]):
        raise ManifestError("SFSS_GATEWAY_MAX_BODY must look like 140m")

    kinds = {zone["kind"] for zone in zones}
    if "data" not in kinds:
        raise ManifestError("at least one data zone is required")
    if "management" not in kinds:
        raise ManifestError("at least one management zone is required")

    networks, addresses, names, ports = [], [], set(), set()
    for zone in zones:
        label = f"zone {zone['id']!r}"
        for field in REQUIRED_ZONE_FIELDS:
            if not zone[field.lower()]:
                raise ManifestError(f"{label} is missing SFSS_ZONE_{zone['id'].upper()}_{field}")
        if zone["kind"] not in ZONE_KINDS:
            raise ManifestError(f"{label} KIND must be one of {', '.join(ZONE_KINDS)}")
        if zone["profile"] not in PROFILE_BY_KIND[zone["kind"]]:
            allowed = ", ".join(PROFILE_BY_KIND[zone["kind"]])
            raise ManifestError(f"{label} PROFILE must be {allowed} for a {zone['kind']} zone")
        if not CN_PATTERN.fullmatch(zone["cn"]):
            raise ManifestError(f"{label} CN is not a valid certificate common name")
        if zone["cn"] in names:
            raise ManifestError(f"{label} reuses gateway certificate CN {zone['cn']!r}")
        names.add(zone["cn"])
        if not manifest["local_mode"]:
            if not zone["nic"]:
                raise ManifestError(f"{label} requires SFSS_ZONE_{zone['id'].upper()}_NIC unless SFSS_LOCAL_MODE=true")
            if not NIC_PATTERN.fullmatch(zone["nic"]):
                raise ManifestError(f"{label} NIC is not a plausible interface name")
        if zone["port"]:
            if not manifest["local_mode"]:
                raise ManifestError(f"{label} PORT is only used with SFSS_LOCAL_MODE=true")
            if not zone["port"].isdigit() or not 1 <= int(zone["port"]) <= 65535:
                raise ManifestError(f"{label} PORT must be 1-65535")
            if zone["port"] in ports:
                raise ManifestError(f"{label} reuses published port {zone['port']}")
            ports.add(zone["port"])
        try:
            network = ipaddress.ip_network(zone["subnet"], strict=True)
            address = ipaddress.ip_address(zone["address"])
        except ValueError as exc:
            raise ManifestError(f"{label} has an invalid SUBNET or ADDRESS: {exc}") from None
        for existing in networks:
            if network.overlaps(existing):
                raise ManifestError(f"{label} subnet {network} overlaps {existing}")
        if address not in network:
            raise ManifestError(f"{label} ADDRESS {address} is not inside {network}")
        networks.append(network)
        addresses.append(address)
    if len({str(a) for a in addresses}) != len(addresses):
        raise ManifestError("gateway addresses must be unique")


# 管理网关在后端的角色契约值（enforce_gateway_boundary 管理面角色）。
# 这是跨层契约而非区域名；P3 区域注册表落地后改由清单下发。
MANAGEMENT_ROLE = "admin"


def _tokens(manifest: dict, zone: dict) -> dict:
    domain = manifest["blue_hostname"].partition(".")[2] or "internal"
    if zone["kind"] == "management":
        # 管理网关不声明数据区域；角色为管理面（后端契约值，P3 起由区域注册表下发）。
        zone_headers = (f'proxy_set_header X-SFSS-Zone "";\n    '
                        f"proxy_set_header X-SFSS-Gateway-Role {MANAGEMENT_ROLE};")
    else:
        zone_headers = (f"proxy_set_header X-SFSS-Zone {zone['id']};\n    "
                        f"proxy_set_header X-SFSS-Gateway-Role {zone['id']};")
    return {
        "%%ZONE%%": zone["id"],
        "%%PROFILE%%": zone["profile"],
        "%%PORTAL%%": zone["id"],
        "%%SERVER_NAME%%": f"{zone['id']}-gateway.{domain}",
        "%%LISTEN%%": "8443" if manifest["local_mode"] else "443",
        "%%MAX_BODY%%": manifest["max_body"],
        "%%BLUE_HOSTNAME%%": manifest["blue_hostname"],
        "%%ZONE_HEADERS%%": zone_headers,
        "%%CORE_SOCKET%%": manifest["core_socket"],
        "%%CORE_DATA_DIR%%": manifest["core_data_dir"],
        "%%SOCKET_DIR%%": str(Path(manifest["core_socket"]).parent),
    }


def _substitute(text: str, tokens: dict) -> str:
    for name, value in tokens.items():
        text = text.replace(name, str(value))
    return text


def render_gateway(manifest: dict, zone: dict, out: Path) -> None:
    tokens = _tokens(manifest, zone)
    out.mkdir(parents=True, exist_ok=True)
    include = f"include /etc/nginx/proxy-{zone['id']}.inc;"
    routes = (HERE / "templates" / "routes" / f"{zone['profile']}.conf").read_text(encoding="utf-8")
    tokens["%%ROUTES%%"] = _substitute(routes, tokens).replace("%%INCLUDE%%", include).rstrip("\n")
    tokens["%%INCLUDE%%"] = include
    header = ("worker_processes 2;\npid /tmp/nginx.pid;\nerror_log /dev/stderr warn;\n"
              "events { worker_connections 1024; }\nhttp {\n"
              "  include /etc/nginx/mime.types;\n  access_log /dev/stdout;\n"
              "  client_body_temp_path /tmp/client_body;\n  proxy_temp_path /tmp/proxy;\n"
              "  fastcgi_temp_path /tmp/fastcgi;\n  uwsgi_temp_path /tmp/uwsgi;\n"
              "  scgi_temp_path /tmp/scgi;\n")
    gateway = _substitute((HERE / "templates" / "gateway.conf.template").read_text(encoding="utf-8"), tokens)
    (out / f"{zone['id']}.conf").write_text(header + gateway + "\n}\n", encoding="utf-8")
    proxy = _substitute((HERE / "templates" / "proxy.inc.template").read_text(encoding="utf-8"), tokens)
    (out / f"proxy-{zone['id']}.inc").write_text(proxy, encoding="utf-8")


def render_blue(manifest: dict, out: Path) -> None:
    tokens = _tokens(manifest, manifest["zones"][0])
    cn_map = "\n".join(f"    ~(^|,)CN={zone['cn']}(,|$) {zone['id']};" for zone in manifest["zones"])
    zone_map = "\n".join(f"    {zone['id']} {zone['id']};" for zone in manifest["zones"] if zone["kind"] == "data")
    tokens["%%CN_MAP%%"] = cn_map
    tokens["%%ZONE_MAP%%"] = zone_map
    blue = _substitute((HERE / "templates" / "blue.conf.template").read_text(encoding="utf-8"), tokens)
    out.mkdir(parents=True, exist_ok=True)
    (out / "blue.conf").write_text(blue, encoding="utf-8")


def render_compose(manifest: dict, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    tokens = _tokens(manifest, manifest["zones"][0])
    blue_networks = "\n".join(
        f"      gw-{zone['id']}-core:\n        aliases: [{manifest['blue_hostname']}]" for zone in manifest["zones"]
    )
    services = []
    for zone in manifest["zones"]:
        publish = f'    ports: ["127.0.0.1:{zone["port"]}:8443"]\n' if manifest["local_mode"] and zone["port"] else ""
        services.append(
            f"  {zone['id']}-gateway:\n"
            "    <<: *nginx\n"
            "    volumes:\n"
            f"      - ${{HOST_STATE_DIR}}/config/nginx/{zone['id']}.conf:/etc/nginx/nginx.conf:ro\n"
            f"      - ${{HOST_STATE_DIR}}/config/nginx/proxy-{zone['id']}.inc:/etc/nginx/proxy-{zone['id']}.inc:ro\n"
            f"      - ${{HOST_STATE_DIR}}/tls/{zone['id']}:/etc/sfss/tls:ro\n"
            "    networks:\n"
            f"      zone-{zone['id']}:\n        ipv4_address: {zone['address']}\n"
            f"      gw-{zone['id']}-core: {{}}\n"
            f"{publish}"
            "    depends_on: [blue]"
        )
    networks = []
    for zone in manifest["zones"]:
        if manifest["local_mode"]:
            networks.append(
                f"  zone-{zone['id']}:\n    ipam:\n      config: [{{subnet: {zone['subnet']}}}]"
            )
        else:
            networks.append(
                f"  zone-{zone['id']}:\n    driver: macvlan\n"
                f"    driver_opts: {{parent: {zone['nic']}}}\n"
                f"    ipam:\n      config: [{{subnet: {zone['subnet']}}}]"
            )
        networks.append(f"  gw-{zone['id']}-core:\n    internal: true")
    tokens["%%BLUE_NETWORKS%%"] = blue_networks
    tokens["%%ZONE_SERVICES%%"] = "\n\n".join(services)
    tokens["%%ZONE_NETWORKS%%"] = "\n".join(networks)
    compose = _substitute((HERE / "templates" / "compose.template.yaml").read_text(encoding="utf-8"), tokens)
    (out / "compose.yaml").write_text(compose, encoding="utf-8")


def render_zone_registry_env(manifest: dict, out: Path) -> None:
    """生成后端区域注册表环境片段：SFSS_ZONES 与本清单一一对应（单一事实来源）。"""
    entries = []
    for zone in manifest["zones"]:
        caps = PROFILE_CAPABILITIES.get(zone["profile"], ())
        entries.append(f"{zone['id']}:{zone['kind']}" +
                       (f":{'+'.join(caps)}" if caps else ""))
    out.mkdir(parents=True, exist_ok=True)
    (out / "zone-registry.env").write_text(
        "# 由 render.py 从 zones.env 生成：并入核心容器 core.env。\n"
        f"SFSS_ZONES={','.join(entries)}\n", encoding="utf-8")


def render(manifest: dict, out: Path) -> None:
    render_compose(manifest, out)
    render_blue(manifest, out / "nginx")
    render_zone_registry_env(manifest, out)
    for zone in manifest["zones"]:
        render_gateway(manifest, zone, out / "nginx")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--zones", required=True, help="zone manifest env file")
    parser.add_argument("--out", default=None, help="output directory (default: rendered/ next to the manifest)")
    parser.add_argument("--check", action="store_true", help="validate only; write nothing")
    args = parser.parse_args(argv)
    try:
        manifest = load_manifest(Path(args.zones))
    except (ManifestError, OSError) as exc:
        print(f"manifest rejected: {exc}", file=sys.stderr)
        return 2
    zones = ", ".join(zone["id"] for zone in manifest["zones"])
    if args.check:
        print(f"manifest ok: {len(manifest['zones'])} zones ({zones})")
        return 0
    out = Path(args.out) if args.out else Path(args.zones).resolve().parent / "rendered"
    render(manifest, out)
    print(f"rendered {len(manifest['zones'])} gateways ({zones}) -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

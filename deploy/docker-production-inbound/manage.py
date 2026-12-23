#!/usr/bin/env python3
"""Explicit, fail-closed single-host deployment operations; no shell evaluation."""
import argparse
import hashlib
import fcntl
import stat
import time
import uuid
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from urllib.parse import urlparse

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
PIN = re.compile(r"(?:[^\s]+@)?sha256:[0-9a-f]{64}\Z")
TLS_FILES = {
    "blue": ("server.pem", "server-key.pem", "client-ca.pem", "client-ca.crl.pem"),
    **{role: ("server.pem", "server-key.pem", "client.pem", "client-key.pem", "blue-ca.pem", "blue-ca.crl.pem")
       for role in ("green", "red", "admin")},
}
# 这些文件只给宿主机上的 Compose/管理员工具读取，不挂载进任何容器。
HOST_ONLY_CONFIG = {"core.env", "compose.env", "deployment.lock.json"}


LANDING_TEMPLATE = REPO / "deploy" / "nginx" / "landing-inbound.conf"      # 内容与方向无关：入站、出站共用
# 审批连接器链路（只有出站部署用）：应答文件给出三个 PEM 的主机路径与连接器地址；prepare 把 PEM 放进秘密目录、
# 生成两把不同的 HMAC 密钥，render 把容器内的路径与证书摘要写进核心配置。原始密钥值永远不进应答文件。
RELAY_FILES = {"APPROVAL_RELAY_CA_FILE": "approval-relay-ca.pem",
               "APPROVAL_RELAY_CLIENT_CERT": "approval-relay-client.pem",
               "APPROVAL_RELAY_CLIENT_KEY": "approval-relay-client-key.pem"}
RELAY_HMAC_FILES = ("approval-submit-hmac", "approval-callback-hmac")
# 核心认识的连接器设置：容器内的文件路径由部署包决定，只有地址、超时与时间窗可以写在应答文件里
RELAY_ANSWER_KEYS = ("SFSS_APPROVAL_RELAY_URL", "SFSS_APPROVAL_RELAY_TIMEOUT_SECONDS", "SFSS_APPROVAL_CALLBACK_MAX_SKEW_SECONDS")
RELAY_SETTINGS = frozenset({*RELAY_ANSWER_KEYS, "SFSS_APPROVAL_RELAY_CA_FILE", "SFSS_APPROVAL_RELAY_CA_SHA256",
                            "SFSS_APPROVAL_RELAY_CLIENT_CERT", "SFSS_APPROVAL_RELAY_CLIENT_CERT_SHA256",
                            "SFSS_APPROVAL_RELAY_CLIENT_KEY", "SFSS_APPROVAL_RELAY_SUBMIT_HMAC_KEY_FILE",
                            "SFSS_APPROVAL_RELAY_CALLBACK_HMAC_KEY_FILE"})
NGINX_HTTP_HEADER = """worker_processes 2;
pid /tmp/nginx.pid;
error_log /dev/stderr warn;
events { worker_connections 1024; }
http {
  include /etc/nginx/mime.types;
  access_log /dev/stdout;
  client_body_temp_path /tmp/client_body;
  proxy_temp_path /tmp/proxy;
  fastcgi_temp_path /tmp/fastcgi;
  uwsgi_temp_path /tmp/uwsgi;
  scgi_temp_path /tmp/scgi;
"""
HOSTNAME_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


def _landing_hostname(value, label):
    value = (value or "").strip().lower()
    if not value or len(value) > 253 or "." not in value or \
            not all(HOSTNAME_LABEL.fullmatch(part) for part in value.split(".")):
        raise ValueError(f"{label} must be a DNS hostname without scheme, port or path")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise ValueError(f"{label} must be a DNS hostname, not an IP address")


def _landing_url(value, label):
    value = (value or "").strip()
    parsed = urlparse(value)
    if parsed.scheme != "https" or parsed.query or parsed.fragment or parsed.username or parsed.password:
        raise ValueError(f"{label} must be a plain https:// URL without credentials, query or fragment")
    if parsed.hostname is None:
        raise ValueError(f"{label} must include a hostname")
    _landing_hostname(parsed.hostname, f"{label} hostname")
    if parsed.port is not None and not 1 <= parsed.port <= 65535:
        raise ValueError(f"{label} port is out of range")
    path = parsed.path
    if path and (not path.startswith("/") or ".." in path or "//" in path):
        raise ValueError(f"{label} path is invalid")
    return value


def _landing_cidrs(value, label):
    networks = []
    for item in (value or "").replace(" ", ",").split(","):
        item = item.strip()
        if not item:
            continue
        try:
            network = ipaddress.ip_network(item, strict=False)
        except ValueError as exc:
            raise ValueError(f"{label} contains an invalid CIDR: {item}") from exc
        if network.prefixlen == 0:
            raise ValueError(f"{label} must not include all addresses (/0)")
        networks.append(network)
    if not networks:
        raise ValueError(f"{label} must list at least one source CIDR")
    return networks


def _access_networks(text, label, *, required=True):
    """命令行上的逗号分隔网段列表 → 规范化列表。None 表示“这一项不修改”。"""
    if text is None: return None
    items = [value.strip() for value in text.split(",") if value.strip()]
    if required and not items: raise ValueError(f"{label} must list at least one network")
    if len(items) > 100: raise ValueError(f"{label} must list at most 100 networks")
    networks = []
    for item in items:
        try:
            network = ipaddress.ip_network(item, strict=False)
        except ValueError as exc:
            raise ValueError(f"{label} contains an invalid network: {item}") from exc
        if network.prefixlen == 0:
            raise ValueError(f"{label} must not include all IPv4 or IPv6 sources")
        if str(network) not in networks: networks.append(str(network))
    return networks


def _sso_issuer(values):
    """校验对接所需的 issuer：独立部署的 Keycloak，只接受 HTTPS，域名、端口与 realm 名由对方决定。"""
    issuer = urlparse((values.get("SFSS_SSO_ISSUER_URL") or "").strip())
    try:
        if (issuer.scheme != "https" or issuer.username is not None or issuer.password is not None
                or issuer.query or issuer.fragment or issuer.params
                or not re.fullmatch(r"/realms/[A-Za-z0-9_-]+", issuer.path)
                or (issuer.port is not None and not 1 <= issuer.port <= 65535)):
            raise ValueError("unexpected issuer shape")
        return values["SFSS_SSO_ISSUER_URL"].strip(), _landing_hostname(issuer.hostname, "issuer hostname")
    except ValueError as exc:
        raise ValueError("SFSS_SSO_ISSUER_URL must be https://<dns-host>[:port]/realms/<name> "
                         "of the independently deployed Keycloak") from exc


def landing_config(values, admin_cidrs):
    """Render the strict entry redirector. Pure function of the reviewed answers.

    Zone is decided only by the client source network ($remote_addr). Sources in
    neither data zone are refused (403); /admin is only visible to the management
    allowlist and is otherwise indistinguishable from any other path (404).
    """
    domain = _landing_hostname(values.get("LANDING_DOMAIN"), "LANDING_DOMAIN")
    targets = {zone: _landing_url(values.get(f"LANDING_{zone.upper()}_URL"), f"LANDING_{zone.upper()}_URL")
               for zone in ("green", "red", "admin")}
    hosts = {zone: urlparse(url).hostname.lower() for zone, url in targets.items()}
    if len(set(hosts.values())) != 3:
        raise ValueError("landing redirect targets must use three distinct portal hostnames")
    if domain in hosts.values():
        raise ValueError("LANDING_DOMAIN must differ from every portal hostname")
    green = _landing_cidrs(values.get("LANDING_GREEN_CIDRS"), "LANDING_GREEN_CIDRS")
    red = _landing_cidrs(values.get("LANDING_RED_CIDRS"), "LANDING_RED_CIDRS")
    for left in green:
        for right in red:
            if left.version == right.version and left.overlaps(right):
                raise ValueError(f"green and red source networks overlap: {left} / {right}")
    admin = [ipaddress.ip_network(value, strict=False) for value in admin_cidrs]
    if any(network.prefixlen == 0 for network in admin):
        raise ValueError("management source allowlist must not include all addresses")
    tokens = {
        "%%LANDING_HOSTNAME%%": domain,
        "%%GREEN_CIDRS%%": "\n".join(f"        {network} green;" for network in green),
        "%%RED_CIDRS%%": "\n".join(f"        {network} red;" for network in red),
        "%%ADMIN_CIDRS%%": "\n".join(f"        {network} 1;" for network in admin),
        "%%GREEN_URL%%": targets["green"],
        "%%RED_URL%%": targets["red"],
        "%%ADMIN_URL%%": targets["admin"],
    }
    body = LANDING_TEMPLATE.read_text()
    for name, value in tokens.items():
        body = body.replace(name, value)
    if "%%" in body:
        raise ValueError("landing template still contains an unresolved token")
    return body.replace("listen 443 ssl", "listen 8443 ssl")


def parse_env(path):
    values = {}
    for number, raw in enumerate(Path(path).read_text().splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if not separator or not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
            raise ValueError(f"invalid literal env line {number}")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if any(character in value for character in ("$", "`", "\x00", "\r", "\n", "\"", "'")):
            raise ValueError(f"unsafe env value at line {number}; use literal values and secret files")
        if key in values:
            raise ValueError(f"duplicate env key: {key}")
        values[key] = value
    return values


def emit(result):
    print(json.dumps(result, sort_keys=True), flush=True)


def docker_environment():
    # Compose gives ambient variables precedence over --env-file. Keep only Docker
    # transport/credential settings and process basics; deployment values come
    # exclusively from the reviewed literal file.
    allowed = {"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "SSL_CERT_FILE", "SSL_CERT_DIR",
               "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"}
    return {key:value for key,value in os.environ.items() if key in allowed}


def run(args, *, capture=False):
    result = subprocess.run([str(item) for item in args], check=True, text=True,
                            stdout=subprocess.PIPE if capture else sys.stderr, env=docker_environment())
    return result.stdout.strip() if capture else None


def copy_key(source, destination, mode):
    """复制一个 TLS 文件：私钥一创建就是 0400（证书 0444）。

    此前 shutil.copyfile 按进程掩码写出 0644，放进 0755 的目录，要到后面的一次性容器才改成 0400；中途失败或被打断，
    私钥就一直全局可读（2026-12 的安全审计）。目标必须不存在，不跟随符号链接。
    """
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with open(source, "rb") as original, os.fdopen(descriptor, "wb") as target:
        shutil.copyfileobj(original, target)


def sha(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("hash input must be a regular file")
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
        after = os.fstat(stream.fileno())
        identity = lambda info: (info.st_dev, info.st_ino, info.st_size,
                                 info.st_mtime_ns, info.st_ctime_ns)
        if identity(before) != identity(after):
            raise ValueError("hash input changed during verification")
        return digest.hexdigest()


def regular(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected a regular non-link file: {path}")
    return path


def outside(path, root):
    return path != root and root not in path.parents


DIRECTIONS = {"inbound": "in", "outbound": "out", "bidirectional": "bi"}


def direction_profile(mode):
    """部署方向（应答文件里的 SFSS_DEPLOYMENT_MODE，缺省为 inbound）决定的一切命名。

    同一个部署包按方向渲染：容器内的数据、套接字与秘密目录，蓝区内部主机名，网关模板与代理片段的
    前缀，默认的项目名、镜像前缀与备份目录。核心在生产模式下要求套接字目录是 /run/sfss-<方向>，
    所以这些不能沿用另一个方向的名字。

    bidirectional 是单核心同时承载两个方向（2026-12-17 起，方案见 docs/BIDIRECTIONAL_DEPLOYMENT_PLAN.md）：
    核心要求它的套接字直接位于 /run/sfss，数据与秘密目录同样不带方向后缀（路线图
    docs/SINGLE_CORE_ZONE_GATEWAY_REFACTOR_EVALUATION.md 的 P2）；其余命名沿用同一个规律，简写是 bi。
    """
    mode = str(mode or "inbound").strip().lower()
    if mode not in DIRECTIONS:
        raise ValueError("SFSS_DEPLOYMENT_MODE must be inbound, outbound or bidirectional")
    short = DIRECTIONS[mode]
    suffix = "" if mode == "bidirectional" else f"-{mode}"
    return {"mode": mode, "short": short,
            "data_dir": f"/srv/sfss{suffix}", "run_dir": f"/run/sfss{suffix}", "secrets_dir": f"/run/credentials/sfss{suffix}",
            "blue_common_name": f"blue-{short}-sfss.internal", "proxy_prefix": f"sfss-{short}",
            "blue_template": f"blue-core-{mode}.conf", "template_suffix": f"-{mode}.conf",
            "portal_suffix": f"-{short}.sfss.example.internal", "env_example": f"sfss-{mode}.env.example",
            "project": f"sfss-{mode}-production", "image_prefix": f"sfss-{mode}", "backup_dir": f"/var/backups/sfss-{mode}"}


def configuration(values):
    for key in ("HOST_STATE_DIR", "HOST_SECRETS_DIR", "HOST_TLS_DIR"):
        if key not in values or not Path(values[key]).is_absolute():
            raise ValueError(f"{key} must be an absolute path")
        original = Path(values[key])
        if original.resolve() != original:
            raise ValueError(f"{key} must not contain symlinks or relative components")
    state, secrets = Path(values["HOST_STATE_DIR"]), Path(values["HOST_SECRETS_DIR"])
    for path in (state, secrets):
        if not outside(path, REPO) or path == Path("/"):
            raise ValueError("runtime state and secrets must be outside the source repository")
    if not outside(secrets, state) or not outside(state, secrets):
        raise ValueError("secret directory and state directory must be separate trees")
    values["SFSS_DEPLOYMENT_MODE"] = direction_profile(values.get("SFSS_DEPLOYMENT_MODE"))["mode"]
    project = values.get("COMPOSE_PROJECT_NAME", direction_profile(values["SFSS_DEPLOYMENT_MODE"])["project"])
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", project):
        raise ValueError("invalid compose project name")
    values["COMPOSE_PROJECT_NAME"] = project
    for key in ("GREEN_PORT", "RED_PORT", "ADMIN_PORT"):
        port = int(values.get(key, {"GREEN_PORT":8443, "RED_PORT":8444, "ADMIN_PORT":8445}[key]))
        # Docker 发布端口不需要宿主机特权：允许门户直接使用 443（同一地址上只能有一个服务占用）。
        if not (port == 443 or 1024 <= port <= 65535):
            raise ValueError("gateway ports must be 443 or between 1024 and 65535")
        values[key] = str(port)
    if len({values[key] for key in ("GREEN_PORT", "RED_PORT", "ADMIN_PORT")}) != 3:
        raise ValueError("gateway host ports must be distinct")
    if values.get("LANDING_DOMAIN", "").strip():
        try:
            port = int(values.get("LANDING_PORT", "8446"))
        except (TypeError, ValueError) as exc:
            raise ValueError("LANDING_PORT must be an integer") from exc
        if not (port == 443 or 1024 <= port <= 65535):
            raise ValueError("landing port must be 443 or between 1024 and 65535")
        values["LANDING_PORT"] = str(port)
        if values["LANDING_PORT"] in {values[key] for key in ("GREEN_PORT", "RED_PORT", "ADMIN_PORT")}:
            raise ValueError("landing host port must be distinct from the gateway ports")
    published = {key: values.get(key) for key in ("GREEN_PORT", "RED_PORT", "ADMIN_PORT", "LANDING_PORT")}
    if values.get("SFSS_SSO_ISSUER_URL", "").strip():
        _sso_issuer(values)
    if len(set(published.values())) != len(published):
        raise ValueError("published host ports must be distinct (green, red, admin, landing)")
    ipaddress.ip_address(values.get("BIND_ADDRESS", "127.0.0.1"))
    for key in ("GATEWAY_SUBNET", "SCANNER_SUBNET", "IDENTITY_SUBNET", "LANDING_SUBNET"):
        default = {"GATEWAY_SUBNET":"172.29.10.0/24", "SCANNER_SUBNET":"172.29.11.0/24",
                   "IDENTITY_SUBNET":"172.29.12.0/24", "LANDING_SUBNET":"172.29.13.0/24"}[key]
        network = ipaddress.ip_network(values.get(key, default))
        if network.version != 4 or network.num_addresses < 16:
            raise ValueError("deployment networks require IPv4 subnets with at least 16 addresses")
        values[key] = str(network)
    # 区域门户允许访问的来源网段（可选）：留空表示不限制。只是全新部署的初始值，此后以数据库记录为准。
    for key in ("GREEN_PORTAL_CIDRS", "RED_PORTAL_CIDRS"):
        values[key] = ",".join(str(network) for network in _access_networks(values.get(key, ""), key, required=False))
    for key, network_key in (("BLUE_ADDRESS", "GATEWAY_SUBNET"), ("CLAMAV_ADDRESS", "SCANNER_SUBNET")):
        expected = str(ipaddress.ip_network(values[network_key]).network_address + 10)
        if key in values and values[key] != expected:
            raise ValueError(f"{key} is derived from the reviewed subnet")
        values[key] = expected
    return state, secrets


class Deployment:
    def __init__(self, answers):
        self.answers_path = Path(answers)      # 原地升级时要改写其中的发布编号
        self.values = parse_env(answers)
        self.state, self.secrets = configuration(self.values)
        self.profile = direction_profile(self.values["SFSS_DEPLOYMENT_MODE"])
        self.direction = self.profile["mode"]
        # 容器内的路径与命名随部署方向变化（见 direction_profile）
        self.data_dir, self.run_dir, self.secrets_dir = self.profile["data_dir"], self.profile["run_dir"], self.profile["secrets_dir"]
        self.blue_common_name, self.proxy_prefix = self.profile["blue_common_name"], self.profile["proxy_prefix"]
        self.config = self.state / "config"
        self.lock_path = self.config / "images.lock.json"
        self.compose_env = self.config / "compose.env"

    def landing_enabled(self):
        return bool(self.values.get("LANDING_DOMAIN", "").strip())

    def relay_enabled(self):
        """是否接了审批连接器：三个 PEM 的主机路径与连接器地址要么都给，要么都不给。只给承载外发方向的部署——
        没有外发申请就没有审批通知；出站和双向可以接，入站不行。"""
        given = [key for key in RELAY_FILES if self.values.get(key, "").strip()]
        url = self.values.get("SFSS_APPROVAL_RELAY_URL", "").strip()
        if not given and not url:
            return False
        if self.direction not in ("outbound", "bidirectional"):
            raise ValueError("the approval connector carries approval notices of outbound transfers: it is set on an "
                             "outbound or bidirectional deployment (SFSS_DEPLOYMENT_MODE)")
        if len(given) != len(RELAY_FILES) or not url:
            raise ValueError("the approval connector needs APPROVAL_RELAY_CA_FILE, APPROVAL_RELAY_CLIENT_CERT, "
                             "APPROVAL_RELAY_CLIENT_KEY and SFSS_APPROVAL_RELAY_URL together")
        return True

    def accepts_unified_fault_domain(self):
        """应答文件是否显式接受了统一故障域（与核心的判断一致：1 / true / yes）。只有双向部署需要。"""
        return self.values.get("SFSS_ACCEPT_UNIFIED_FAULT_DOMAIN", "").strip().lower() in {"1", "true", "yes"}

    def relay_settings(self):
        """核心容器里连接器链路的设置。PEM 在秘密目录里（核心本来就只读挂载它，不新增挂载），两把 HMAC 密钥由
        prepare 生成；证书与 CA 的摘要按应答文件给的文件计算，写进配置后核心启动时逐字节核对。"""
        result = {"SFSS_APPROVAL_RELAY_URL": self.values["SFSS_APPROVAL_RELAY_URL"].strip(),
                  "SFSS_APPROVAL_RELAY_SUBMIT_HMAC_KEY_FILE": self.secrets_dir + "/" + RELAY_HMAC_FILES[0],
                  "SFSS_APPROVAL_RELAY_CALLBACK_HMAC_KEY_FILE": self.secrets_dir + "/" + RELAY_HMAC_FILES[1],
                  # 超时与时间窗可以用应答文件调整（核心自己校验取值范围）；没写时与核心的缺省值相同
                  "SFSS_APPROVAL_RELAY_TIMEOUT_SECONDS": self.values.get("SFSS_APPROVAL_RELAY_TIMEOUT_SECONDS", "").strip() or "10",
                  "SFSS_APPROVAL_CALLBACK_MAX_SKEW_SECONDS": self.values.get("SFSS_APPROVAL_CALLBACK_MAX_SKEW_SECONDS", "").strip() or "300"}
        for key, name in RELAY_FILES.items():
            result["SFSS_" + key] = self.secrets_dir + "/" + name
        # 核心启动时核对证书与 CA 的摘要（生产模式的强制要求）；私钥不留摘要
        for key, pin in (("APPROVAL_RELAY_CA_FILE", "SFSS_APPROVAL_RELAY_CA_SHA256"),
                         ("APPROVAL_RELAY_CLIENT_CERT", "SFSS_APPROVAL_RELAY_CLIENT_CERT_SHA256")):
            result[pin] = sha(regular(self.values[key]))
        return result

    def admin_source_cidrs(self):
        cidrs = []
        for value in self.values["SFSS_ADMIN_SOURCE_CIDRS"].split(","):
            network = ipaddress.ip_network(value.strip())
            cidrs.append(str(network))
            if network.prefixlen == 0:
                raise ValueError("management source allowlist must not include all IPv4 or IPv6 sources")
        return cidrs

    def render_landing(self):
        """Render the optional entry redirector; no-op when LANDING_DOMAIN is unset."""
        if not self.landing_enabled():
            return None
        content = NGINX_HTTP_HEADER + landing_config(self.values, self.admin_source_cidrs()) + "\n}\n"
        (self.config / "landing.conf").write_text(content)
        return self.config / "landing.conf"

    def tls_files(self):
        files = dict(TLS_FILES)
        if self.landing_enabled():
            files["landing"] = ("server.pem", "server-key.pem")
        return files

    def lock(self, core=False):
        regular(self.lock_path)
        lock = json.loads(self.lock_path.read_text())
        names = ["PYTHON_IMAGE", "NGINX_IMAGE", "CLAMAV_IMAGE"]
        if core: names += ["CORE_IMAGE", "UPDATER_IMAGE"]
        if "S3_IMAGE" in lock: names += ["S3_IMAGE"]
        for name in tuple(names):
            if not PIN.fullmatch(lock.get(name, "")):
                raise ValueError(f"unlocked image: {name}; run lock-images/build explicitly")
            observed = run(["docker", "image", "inspect", lock[name], "--format", "{{.Id}}"], capture=True)
            if lock.get(name + "_ID") != observed:
                raise ValueError(f"local image identity changed: {name}")
        if not self.compose_env_matches(lock):
            raise ValueError("compose.env differs from the reviewed answers and immutable image lock")
        if core:
            effective = json.loads(self.compose("config", "--format", "json", capture=True))
            for name, service in effective["services"].items():
                expected_image = (lock["UPDATER_IMAGE"] if name == "updater" else lock["CORE_IMAGE"] if name == "core"
                                  else lock["CLAMAV_IMAGE"] if name == "clamav" else lock["S3_IMAGE"] if name == "minio"
                                  else lock["NGINX_IMAGE"])
                if service.get("image") != expected_image:
                    raise ValueError(f"effective service image differs from image lock: {name}")
                if service.get("privileged") or service.get("cap_add") or service.get("devices") or service.get("pid") == "host" or service.get("ipc") == "host":
                    raise ValueError(f"effective service adds unreviewed host privileges: {name}")
                if service.get("user") != "10001:10001" or not service.get("read_only") or service.get("cap_drop") != ["ALL"]:
                    raise ValueError(f"effective service sandbox differs from reviewed baseline: {name}")
                for volume in service.get("volumes", []):
                    if volume.get("type") != "bind":
                        raise ValueError("only reviewed host bind paths are allowed")
                    path = Path(volume["source"])
                    if not (path == self.secrets or path == self.state or self.state in path.parents):
                        raise ValueError("effective volume is outside the deployment's reviewed paths")
            expected_mounts = {
                "core": {(str(self.state / "data"), self.data_dir, False),
                         (str(self.state / "socket"), self.run_dir, False),
                         (str(self.state / "updater-socket"), "/run/sfss-updater", True),
                         (str(self.config / "clamd.conf"), "/etc/sfss/clamd.conf", True),
                         (str(self.secrets), self.secrets_dir, True),
                         (str(self.config / "production.yar"), "/etc/sfss/rules/production.yar", True),
                         (str(self.config / "core-ca-bundle.pem"), "/etc/sfss/core-ca-bundle.pem", True)},
                "blue": {(str(self.config / "blue.conf"), "/etc/nginx/nginx.conf", True),
                         (str(self.state / "tls/blue"), "/etc/sfss/tls", True),
                         (str(self.state / "socket"), self.run_dir, True)},
                "updater": {(str(self.config / "updater-freshclam.conf"), "/etc/sfss/freshclam.conf", True),
                            (str(self.state / "clamdb"), "/var/lib/clamav", False),
                            (str(self.state / "updater-socket"), "/run/sfss-updater", False)},
                "clamav": {(str(self.config / "clamd.conf"), "/etc/clamav/clamd.conf", True),
                           (str(self.state / "clamdb"), "/var/lib/clamav", True),
                           (str(self.state / "scanner-tmp"), "/tmp", False)},
                "minio": {(str(self.state / "s3-data"), "/data", False),
                          (str(self.secrets), self.secrets_dir, True)},
                "landing": {(str(self.config / "landing.conf"), "/etc/nginx/nginx.conf", True),
                            (str(self.state / "tls" / "landing"), "/etc/sfss/tls", True)},
                **{role: {(str(self.config / f"{role}.conf"), "/etc/nginx/nginx.conf", True),
                          (str(self.config / f"{self.proxy_prefix}-{role}-proxy.inc"), f"/etc/nginx/{self.proxy_prefix}-{role}-proxy.inc", True),
                          (str(self.config / "gateway-entrypoint.sh"), "/opt/sfss/gateway-entrypoint.sh", True),
                          (str(self.state / "tls" / role), "/etc/sfss/tls", True)} for role in ("green", "red", "admin")},
            }
            for name, expected in expected_mounts.items():
                if name not in effective["services"]:
                    continue  # profiles 门控的服务（如 minio）未启用时不参与比对
                actual = {(volume["source"], volume["target"], volume.get("read_only", False))
                          for volume in effective["services"][name].get("volumes", [])}
                if actual != expected:
                    raise ValueError(f"effective per-component mounts differ from baseline: {name}")
            for name in ("blue", "green", "red", "admin") + (("landing",) if "landing" in effective["services"] else ()):
                service = effective["services"][name]
                if name in ("green", "red", "admin"):
                    # 区域网关：nginx + 心跳循环（gateway-entrypoint.sh），区域健康状态的数据来源
                    if (service.get("entrypoint") != ["/bin/sh", "/opt/sfss/gateway-entrypoint.sh"]
                            or service.get("command")):
                        raise ValueError(f"effective zone gateway entrypoint differs from baseline: {name}")
                elif service.get("entrypoint") != ["nginx"] or service.get("command") != ["-g", "daemon off;"]:
                    raise ValueError(f"effective nginx entrypoint differs from baseline: {name}")
            if effective["services"]["core"].get("entrypoint") or effective["services"]["core"].get("command"):
                raise ValueError("core must use the sealed image's single-process entrypoint")
            if effective["services"]["clamav"].get("entrypoint") != ["clamd"]:
                raise ValueError("ClamAV must run clamd directly as UID10001")
            if effective["services"]["updater"].get("entrypoint") != ["python3", "/opt/updater.py"] or effective["services"]["updater"].get("command"):
                raise ValueError("updater must use the fixed signature updater entrypoint")
            expected_networks = {"updater":{"updates"}, "core":{"scanner","identity","s3"}, "clamav":{"scanner"}, "blue":{"gateway"},
                                 "green":{"gateway"}, "red":{"gateway"}, "admin":{"gateway"}}
            if "minio" in effective["services"]: expected_networks["minio"] = {"s3"}
            if self.landing_enabled() and "landing" not in effective["services"]:
                raise ValueError("landing entry is configured but not active; check COMPOSE_PROFILES")
            if "landing" in effective["services"]: expected_networks["landing"] = {"landing"}
            if set(effective["services"]) != set(expected_networks):
                raise ValueError("effective service inventory differs from reviewed deployment")
            for name, expected_connections in expected_networks.items():
                service = effective["services"][name]
                if set(service.get("networks", {})) != expected_connections:
                    raise ValueError(f"effective network connections differ from baseline: {name}")
                if "no-new-privileges:true" not in service.get("security_opt", []):
                    raise ValueError(f"no-new-privileges protection is missing: {name}")
                if not service.get("mem_limit") or not service.get("pids_limit") or not service.get("cpus"):
                    raise ValueError(f"effective service lacks reviewed resource limits: {name}")
            if not effective["networks"]["scanner"].get("internal"):
                raise ValueError("scanner network must be private and internal")
            if "minio" in effective["services"] and not effective["networks"]["s3"].get("internal"):
                raise ValueError("s3 network must be private and internal")
            for name in ("core", "blue", "clamav", "updater"):
                if effective["services"][name].get("ports"):
                    raise ValueError("core, blue ingress and scanner must have no host published ports")
        return lock

    def compose_env_matches(self, lock):
        """compose.env 必须恰好是“应答值 + 镜像锁”的内容。比较的是 self.values，所以它必须与应答文件一致（见 render）。"""
        return parse_env(self.compose_env) == self.compose_items(lock)

    def save_lock(self, lock):
        self.config.mkdir(parents=True, exist_ok=True, mode=0o755)
        self.lock_path.write_text(json.dumps(lock, sort_keys=True, indent=2) + "\n")
        self.write_compose_env(lock)

    def compose_items(self, lock):
        """compose.env 的完整内容：应答值、锁定的镜像引用与启用的 profile。"""
        # 企业 CA 的宿主机路径只供管理工具使用，不进入 compose.env。
        items = {**self.values, **{key:value for key,value in lock.items() if key.endswith("_IMAGE")}}
        items = {key:value for key,value in items.items() if not key.startswith("SFSS_") and key != "TRUSTED_CA_FILE"}
        profiles = []
        if "S3_IMAGE" in lock: profiles.append("s3")
        if self.landing_enabled(): profiles.append("landing")
        if profiles: items["COMPOSE_PROFILES"] = ",".join(profiles)
        # 容器内的路径与命名随部署方向变化：compose.yaml 用 ${变量:-入站默认值} 引用它们
        items.update({"CONTAINER_DATA_DIR": self.data_dir, "CONTAINER_RUN_DIR": self.run_dir,
                      "CONTAINER_SECRETS_DIR": self.secrets_dir, "BLUE_COMMON_NAME": self.blue_common_name,
                      "PROXY_INC_PREFIX": self.proxy_prefix})
        return items

    def write_compose_env(self, lock):
        items = self.compose_items(lock)
        # Compose reads this literal file; input parser rejects interpolation metacharacters.
        self.compose_env.write_text("".join(f"{key}={value}\n" for key,value in sorted(items.items())
                                           if not key.startswith("SFSS_")))
        # 只供宿主机上的管理工具读取。
        os.chmod(self.compose_env, 0o600)

    def compose(self, *args, capture=False):
        return run(["docker", "compose", "--env-file", self.compose_env, "-f", HERE / "compose.yaml", *args], capture=capture)

    def change_compose_prefix(self, compose_override=None):
        prefix = ["docker", "compose", "--env-file", self.compose_env, "-f", HERE / "compose.yaml"]
        if compose_override:
            override = regular(Path(compose_override).absolute())
            prefix += ["-f", override]
            baseline = json.loads(self.compose("config", "--format", "json", capture=True))
            effective = json.loads(run([*prefix, "config", "--format", "json"], capture=True))
            # Test fixtures may add networks and services, but must not replace
            # production images, commands, mounts, privileges or environment.
            for name, original in baseline["services"].items():
                observed = effective.get("services", {}).get(name, {})
                if ({k:v for k,v in original.items() if k != "networks"} !=
                        {k:v for k,v in observed.items() if k != "networks"}):
                    raise ValueError(f"compose override changes protected service configuration: {name}")
                for network, value in original.get("networks", {}).items():
                    if network not in observed.get("networks", {}) or (observed["networks"][network] or {}) != (value or {}):
                        raise ValueError(f"compose override changes protected service network: {name}")
            for name, network in baseline.get("networks", {}).items():
                if effective.get("networks", {}).get(name) != network:
                    raise ValueError(f"compose override changes protected network: {name}")
        return prefix

    def apply_clamav(self, compose_override=None):
        """Apply saved policy without rebuilding images or discarding data."""
        self.lock(core=True)
        prefix = self.change_compose_prefix(compose_override)
        snapshot = self.state / "changes" / ("clamav-" + uuid.uuid4().hex)
        snapshot.mkdir(parents=True, mode=0o700)
        shutil.copytree(self.config, snapshot / "config")
        try:
            run([*prefix, "stop", "core"])
            fingerprint = self.fingerprint()
            preflight = self.preflight()
            if preflight.get("status") != "ok" or not preflight.get("production_candidate"):
                raise ValueError("production preflight did not approve this configuration")
            run([*prefix, "up", "-d", "--pull", "never", "--no-build", "--wait", "--wait-timeout", "360",
                 "clamav", "updater"])
            # Recreate core so its env_file supplies the new accepted fingerprint.
            run([*prefix, "up", "-d", "--no-deps", "--force-recreate", "--pull", "never", "--no-build",
                 "--wait", "--wait-timeout", "360", "core"])
            run([*prefix, "up", "-d", "--pull", "never", "--no-build", "--wait", "--wait-timeout", "360",
                 "blue", "green", "red", "admin"])
        except (OSError, ValueError, subprocess.CalledProcessError) as exc:
            try:
                run([*prefix, "stop", "core"])
            except (OSError, subprocess.CalledProcessError) as stop_error:
                raise ValueError(f"ClamAV change failed; core stop also failed: {stop_error}; "
                                 f"check service state manually; configuration snapshot: {snapshot}; cause: {exc}") from exc
            raise ValueError(f"ClamAV change failed; core remains stopped; configuration snapshot: {snapshot}; cause: {exc}") from exc
        return {"status":"ok", "operation":"apply-clamav", "fingerprint":fingerprint,
                "preflight":preflight, "configuration_snapshot":str(snapshot),
                "persistent_data_preserved":True, "images_rebuilt":False}

    def update_domain(self, zone, domain, certificate, private_key, compose_override=None):
        if zone not in ("admin", "green", "red"):
            raise ValueError("--zone must be admin, green or red")
        if not domain or len(domain) > 253 or not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label) for label in domain.split(".")):
            raise ValueError("--domain must be a DNS hostname without scheme, port or path")
        domain = domain.lower()
        try:
            ipaddress.ip_address(domain)
        except ValueError:
            pass
        else:
            raise ValueError("--domain must be a DNS hostname, not an IP address")
        if not certificate or not private_key:
            raise ValueError("update-domain requires --certificate (PEM chain) and --private-key")
        certificate, private_key = regular(Path(certificate).absolute()), regular(Path(private_key).absolute())
        cert_bytes, key_bytes = certificate.read_bytes(), private_key.read_bytes()
        # Validate the exact staged bytes that will be installed.
        import tempfile
        with tempfile.TemporaryDirectory(prefix="sfss-domain-") as scratch:
            cert_path, key_path = Path(scratch) / "server.pem", Path(scratch) / "server-key.pem"
            cert_path.write_bytes(cert_bytes)
            key_path.write_bytes(key_bytes)
            os.chmod(key_path, 0o600)
            # OpenSSL checkhost may report a mismatch with a zero exit status.
            try:
                matched = run(["openssl", "x509", "-in", cert_path, "-noout", "-checkhost", domain], capture=True)
            except subprocess.CalledProcessError as exc:
                raise ValueError("certificate does not cover the new domain") from exc
            if "does match certificate" not in matched:
                raise ValueError("certificate does not cover the new domain")
            extensions = run(["openssl", "x509", "-in", cert_path, "-noout", "-ext", "subjectAltName"], capture=True)
            if "DNS:" not in extensions:
                raise ValueError("server certificate must contain a DNS subjectAltName")
            run(["openssl", "x509", "-in", cert_path, "-noout", "-checkend", "0"], capture=True)
            start = run(["openssl", "x509", "-in", cert_path, "-noout", "-startdate"], capture=True)
            from datetime import datetime, timezone
            valid_from = datetime.strptime(start.split("=", 1)[1], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            if valid_from.timestamp() > time.time():
                raise ValueError("certificate is not yet valid")
            cert_public = run(["openssl", "x509", "-in", cert_path, "-pubkey", "-noout"], capture=True)
            key_public = run(["openssl", "pkey", "-in", key_path, "-passin", "pass:", "-pubout"], capture=True)
            if cert_public != key_public:
                raise ValueError("certificate and private key do not match")
        lock = self.lock(core=True)
        prefix = self.change_compose_prefix(compose_override)
        nginx_path = regular(self.config / (zone + ".conf"))
        original = nginx_path.read_text()
        pattern = r"(?m)^(\s*server_name\s+)([^;\n]+);"
        if len(re.findall(pattern, original)) != 1:
            raise ValueError("gateway server_name directive is ambiguous")
        previous = re.search(pattern, original).group(2).strip()
        replacement = re.sub(pattern, lambda match: match.group(1) + domain + ";", original)
        snapshot = self.state / "changes" / ("domain-" + uuid.uuid4().hex)
        snapshot.mkdir(parents=True, mode=0o700)
        shutil.copytree(self.config, snapshot / "config")
        staging = snapshot / "new-tls"
        staging.mkdir(mode=0o700)
        (staging / "server.pem").write_bytes(cert_bytes)
        (staging / "server-key.pem").write_bytes(key_bytes)
        os.chmod(staging / "server-key.pem", 0o400)
        tls = self.state / "tls" / zone
        script = """import os,shutil,stat
from pathlib import Path
target=Path('/tls'); backup=Path('/change/old-tls'); backup.mkdir(mode=0o700)
for name in ('server.pem','server-key.pem'):
 p=target/name
 if not stat.S_ISREG(p.lstat().st_mode): raise SystemExit('TLS target must be a regular file')
 shutil.copy2(p,backup/name)
 os.chmod(backup/name,0o400)
for name in ('server.pem','server-key.pem'):
 p=target/name
 # Keep the existing inode so running bind mounts can observe the change.
 p.write_bytes((Path('/change/new-tls')/name).read_bytes())
 os.chown(p,10001,10001); os.chmod(p,0o400 if 'key' in name else 0o444)
"""
        try:
            run([*prefix, "stop", "core"])
            run(["docker", "run", "--rm", "--network", "none", "--read-only", "--user", "0:0", "--cap-drop", "ALL",
                 "--cap-add", "CHOWN", "--cap-add", "FOWNER", "--cap-add", "DAC_OVERRIDE",
                 "--mount", f"type=bind,src={snapshot},dst=/change", "--mount", f"type=bind,src={tls},dst=/tls",
                 lock["PYTHON_IMAGE"], "python", "-c", script])
            nginx_path.write_text(replacement)
            result = self.apply_clamav(compose_override)
            run([*prefix, "exec", "-T", zone, "nginx", "-t"])
            run([*prefix, "exec", "-T", zone, "nginx", "-s", "reload"])
        except (OSError, ValueError, subprocess.CalledProcessError) as exc:
            try:
                run([*prefix, "stop", "core"])
            except (OSError, subprocess.CalledProcessError) as stop_error:
                raise ValueError(f"domain change failed; core stop also failed: {stop_error}; check service state manually; snapshot: {snapshot}; cause: {exc}") from exc
            raise ValueError(f"domain change failed; core remains stopped; snapshot: {snapshot}; cause: {exc}") from exc
        return {**result, "operation":"update-domain", "zone":zone, "previous_domain":previous,
                "domain":domain, "domain_snapshot":str(snapshot), "dns_updated":False}

    def offline(self):
        listing = self.compose("ps", "--all", "--format", "json", "core", capture=True)
        if listing:
            records = json.loads(listing) if listing.startswith("[") else [json.loads(line) for line in listing.splitlines()]
            if any(row.get("State") not in {"exited", "created", "dead"} for row in records):
                raise ValueError("stop the core before an offline operation; run down")

    def validate_state(self, initialize=False):
        script = ("import runpy; from pathlib import Path; "
                  "runpy.run_path('/opt/sfss/core-entrypoint.py',run_name='sfss_guard')['validate_tree']"
                  f"(Path('{self.data_dir}'), require_database={not initialize!r})")
        self.compose("run", "--rm", "--no-deps", "--entrypoint", "python", "core", "-c", script)

    def admin(self, *args):
        self.validate_state(initialize=args[0] == "initialize")
        output = self.compose("run", "--rm", "--no-deps", "--entrypoint", "sfss-admin", "core", *args, capture=True)
        return json.loads(output)

    # ---- 网络访问白名单（管理台与统一入口的来源网段）------------------------------------------
    # 记录保存在数据库里（system_config.access_policy，计入配置指纹），网页只读；只能在主机上以 root 经
    # stack.sh set-access-policy 修改。渲染网关与核心配置时以这条记录为准，应答文件里的值只是全新部署的初始值。

    def recorded_access_policy(self):
        """数据库里生效的记录；全新部署（还没有数据目录）时返回 None。

        只看数据目录是否存在：目录本身对管理用户可见，而里面的数据库文件只对服务账号和 root 可读。
        部署完成后如果读不到记录，就让错误如实暴露，不悄悄回落到应答文件里的旧值。
        """
        if not (self.state / "data").is_dir(): return None
        return self.admin("show-access-policy", "--data-dir", self.data_dir)

    @staticmethod
    def _apply_access_policy(values, policy):
        """把记录写回应答值的对应键：此后渲染与校验一律以数据库记录为准。"""
        values["SFSS_ADMIN_SOURCE_CIDRS"] = ",".join(policy["management_source_cidrs"])
        if policy.get("landing_green_cidrs") or policy.get("landing_red_cidrs"):
            values["LANDING_GREEN_CIDRS"] = ",".join(policy["landing_green_cidrs"])
            values["LANDING_RED_CIDRS"] = ",".join(policy["landing_red_cidrs"])
        values["GREEN_PORTAL_CIDRS"] = ",".join(policy.get("green_portal_cidrs") or [])
        values["RED_PORTAL_CIDRS"] = ",".join(policy.get("red_portal_cidrs") or [])

    def show_access_policy(self):
        policy = self.recorded_access_policy()
        if policy is None: raise ValueError("this state directory holds no database: deploy first")
        return {"status":"ok", "operation":"show-access-policy", **policy}

    def seed_access_policy(self):
        """全新部署：把应答文件里的来源网段记入数据库。只在还没有记录时写入，绝不覆盖已有记录。"""
        landing = self.landing_enabled()
        return self.admin("set-access-policy", "--data-dir", self.data_dir, "--initial",
                          "--management-cidrs", ",".join(self.admin_source_cidrs()),
                          "--landing-green-cidrs", self.values.get("LANDING_GREEN_CIDRS", "").strip() if landing else "",
                          "--landing-red-cidrs", self.values.get("LANDING_RED_CIDRS", "").strip() if landing else "",
                          "--green-portal-cidrs", self.values.get("GREEN_PORTAL_CIDRS", ""),
                          "--red-portal-cidrs", self.values.get("RED_PORTAL_CIDRS", ""))

    # 白名单的五个名单：命令行选项、数据库里的字段、校验时用的名称、是否必须至少一项
    ACCESS_OPTIONS = (("--management-cidrs", "management_source_cidrs", "management source networks", True),
                      ("--landing-green-cidrs", "landing_green_cidrs", "landing green source networks", False),
                      ("--landing-red-cidrs", "landing_red_cidrs", "landing red source networks", False),
                      ("--green-portal-cidrs", "green_portal_cidrs", "green portal source networks", False),
                      ("--red-portal-cidrs", "red_portal_cidrs", "red portal source networks", False))

    def set_access_policy(self, management=None, landing_green=None, landing_red=None, green_portal=None, red_portal=None):
        """修改网络访问白名单：写入数据库，并用数据库里的记录重新渲染网关与核心配置。

        每个名单没给出就保持不变。调用方（stack.sh set-access-policy）负责停服、确认，以及之后的 fingerprint 与 up；
        核心此时必须已停止。
        """
        given = {"--management-cidrs": management, "--landing-green-cidrs": landing_green,
                 "--landing-red-cidrs": landing_red, "--green-portal-cidrs": green_portal,
                 "--red-portal-cidrs": red_portal}
        changes = {flag: (_access_networks(given[flag], label, required=required) if given[flag] is not None else None)
                   for flag, _field, label, required in self.ACCESS_OPTIONS}
        if all(value is None for value in changes.values()):
            raise ValueError("nothing to change: pass --management-cidrs, --landing-green-cidrs, --landing-red-cidrs, "
                             "--green-portal-cidrs and/or --red-portal-cidrs")
        lock = self.lock(core=True)
        self.offline()
        current = self.admin("show-access-policy", "--data-dir", self.data_dir)
        if not current.get("recorded"):
            raise ValueError("no access policy is recorded in the database; deploy first (initialize records the deployment values)")
        before = {field: list(current.get(field) or []) for _flag, field, _label, _required in self.ACCESS_OPTIONS}
        merged = {field: (before[field] if changes[flag] is None else changes[flag])
                  for flag, field, _label, _required in self.ACCESS_OPTIONS}
        # 先在内存里用合并后的值过一遍部署包的全部校验（与全新部署相同）；不通过就不碰数据库。
        probe = dict(self.values)
        self._apply_access_policy(probe, merged)
        if self.landing_enabled(): landing_config(probe, merged["management_source_cidrs"])
        self.portal_access_networks("green", probe); self.portal_access_networks("red", probe)
        snapshot = self.state / "changes" / ("access-" + uuid.uuid4().hex)
        snapshot.mkdir(parents=True, mode=0o700)
        shutil.copytree(self.config, snapshot / "config")
        arguments = ["set-access-policy", "--data-dir", self.data_dir]
        for flag, value in changes.items():
            if value is not None: arguments += [flag, ",".join(str(item) for item in value)]
        written = False
        try:
            result = self.admin(*arguments)
            written = True
            self.render(lock)                 # 渲染时读取数据库记录：网关与核心配置随之更新
        except (OSError, ValueError, subprocess.CalledProcessError) as exc:
            self._restore_access_policy(snapshot, before, written, exc)
        return {**result, "operation":"set-access-policy", "before":before, "snapshot":str(snapshot)}

    def _restore_access_policy(self, snapshot, before, written, cause):
        """失败回滚：数据库记录恢复原值（五个名单全部写回），配置目录恢复快照。回滚本身的问题如实报告，不吞掉。"""
        problems = []
        if written:
            try:
                arguments = ["set-access-policy", "--data-dir", self.data_dir]
                for flag, field, _label, _required in self.ACCESS_OPTIONS:
                    arguments += [flag, ",".join(before[field])]
                self.admin(*arguments)
            except (OSError, ValueError, subprocess.CalledProcessError) as exc:
                problems.append(f"database rollback failed: {exc}")
        try:
            for path in (snapshot / "config").iterdir():
                if path.is_file(): shutil.copyfile(path, self.config / path.name)
        except OSError as exc:
            problems.append(f"configuration rollback failed: {exc}")
        state = "; ".join(problems) if problems else "database record and rendered configuration restored"
        raise ValueError(f"access policy change failed and was rolled back ({state}); snapshot: {snapshot}; cause: {cause}") from cause

    def portal_access_networks(self, role, values=None):
        """区域门户允许访问的来源网段：数据库记录里的名单，加上服务器自己的几个地址。

        返回空列表表示不限制（网络能通就能打开门户，再登录）。名单由区域网关执行；服务器自己的地址始终放行，
        是为了健康检查、部署验证（verify）和本机的 status —— 服务器自己经发布端口访问时，网关看到的来源地址是
        BIND_ADDRESS（直接 DNAT）或网桥的网关地址，即网段的第一个可用地址（经 docker-proxy 转发，取决于 Docker 版本），
        两个都放行最稳妥。它们是服务器自己，不是用户网络；gateway 和 heartbeat 只在容器内部访问，来源是 127.0.0.1。
        """
        values = self.values if values is None else values
        key = role.upper() + "_PORTAL_CIDRS"
        listed = [str(network) for network in _access_networks(values.get(key, ""), key, required=False)]
        if not listed:
            return []
        bridge = ipaddress.ip_network(values.get("GATEWAY_SUBNET") or "172.29.10.0/24")
        always = [str(ipaddress.ip_network((values.get("BIND_ADDRESS") or "127.0.0.1") + "/32", strict=False)),
                  f"{bridge[1]}/32", "127.0.0.1/32"]
        return listed + [address for index, address in enumerate(always)
                         if address not in listed and address not in always[:index]]

    @staticmethod
    def _portal_access_block(networks):
        lines = ["    # 门户访问来源白名单（stack.sh set-access-policy）：只有这些来源能打开本门户的页面和接口，其余来源得到 403。",
                 "    # 末尾几项是服务器自己的地址，始终放行：健康检查、部署验证和本机的 status 都从这里访问。"]
        lines += [f"    allow {network};" for network in networks] + ["    deny all;", ""]
        return "\n".join(lines) + "\n"

    def lock_images(self, offline=False):
        defaults = {"PYTHON_IMAGE":"python:3.12-slim-bookworm", "NGINX_IMAGE":"nginx:stable-alpine",
                    "CLAMAV_IMAGE":"clamav/clamav:1.5.4"}
        if (self.state / "data" / "sfss.db").exists():
            raise ValueError("image lock refresh requires a new release state tree; do not mutate an existing deployment")
        lock = {"format":1}
        for name, default in defaults.items():
            source = self.values.get(name + "_SOURCE", default)
            if "CHANGE-ME" in source or source.endswith(":latest") or (":" not in source and "@" not in source):
                raise ValueError("image sources require an explicit version or digest")
            if not offline:
                run(["docker", "pull", source])
            document = json.loads(run(["docker", "image", "inspect", source], capture=True))[0]
            candidates = document.get("RepoDigests", [])
            repository = source.split("@", 1)[0].rsplit(":", 1)[0]
            selected = next((digest for digest in candidates if digest.split("@", 1)[0] == repository), None)
            if not selected and len(candidates) == 1:
                selected = candidates[0]
            if not selected or not PIN.fullmatch(selected):
                raise ValueError(f"registry digest unavailable for {source}")
            lock[name] = selected
            lock[name + "_ID"] = document["Id"]
            lock[name + "_SOURCE"] = source
        for prefix, key in (("S3", "S3_IMAGE_SOURCE"),):
            source = self.values.get(key, "").strip()
            if source:
                self._pin_image(lock, source, offline, prefix)
        lock["python"] = run(["docker", "run", "--rm", "--network", "none", "--read-only", lock["PYTHON_IMAGE"],
                              "python", "-c", "import platform; print(platform.python_version())"], capture=True)
        self.save_lock(lock)
        return {"status":"ok", "lock":str(self.lock_path), "images":lock}

    def _pin_image(self, lock, source, offline, prefix):
        """Pin the S3-compatible server image; optional, gated by profiles=["s3"]."""
        if "CHANGE-ME" in source or source.endswith(":latest") or (":" not in source and "@" not in source):
            raise ValueError("image sources require an explicit version or digest")
        if not offline:
            run(["docker", "pull", source])
        document = json.loads(run(["docker", "image", "inspect", source], capture=True))[0]
        candidates = document.get("RepoDigests", [])
        repository = source.split("@", 1)[0].rsplit(":", 1)[0]
        selected = next((digest for digest in candidates if digest.split("@", 1)[0] == repository), None)
        if not selected and len(candidates) == 1:
            selected = candidates[0]
        if not selected:
            # Offline import via docker load carries no registry digest; the
            # immutable local image ID is the strongest available pin.
            selected = document["Id"]
        if not PIN.fullmatch(selected):
            raise ValueError(f"registry digest unavailable for {source}")
        lock[f"{prefix}_IMAGE"] = selected
        lock[f"{prefix}_IMAGE_ID"] = document["Id"]
        lock[f"{prefix}_IMAGE_SOURCE"] = source

    def lock_image(self, offline=False, prefix="S3"):
        """Pin an optional extra image (S3) on an existing deployment, keeping the rest of the lock."""
        source = self.values.get(f"{prefix}_IMAGE_SOURCE", "").strip()
        if not source:
            raise ValueError(f"{prefix}_IMAGE_SOURCE must be set in the reviewed answers before locking")
        regular(self.lock_path)
        lock = json.loads(self.lock_path.read_text())
        for name in ("PYTHON_IMAGE", "NGINX_IMAGE", "CLAMAV_IMAGE"):
            if name not in lock:
                raise ValueError(f"base images must be locked first: {name}")
        self._pin_image(lock, source, offline, prefix=prefix)
        self.save_lock(lock)
        return {"status":"ok", "operation":f"lock-{prefix.lower()}", "image":lock[f"{prefix}_IMAGE"]}

    # 渲染期间才用数据库里的白名单记录覆盖的应答键；其余时间 self.values 必须与应答文件一致（见 render）。
    RECORDED_POLICY_KEYS = ("SFSS_ADMIN_SOURCE_CIDRS", "LANDING_GREEN_CIDRS", "LANDING_RED_CIDRS",
                            "GREEN_PORTAL_CIDRS", "RED_PORTAL_CIDRS")

    def render(self, lock):
        """渲染网关与核心配置。白名单以数据库记录为准，但只在渲染期间叠加到应答值上。

        self.values 必须始终与应答文件一致：lock() 用它核对 compose.env（“应答值 + 镜像锁”）。此前渲染把记录里的
        名单留在 self.values 里，同一进程里随后再 lock()——原地升级的 fingerprint()——就会发现 compose.env 与“应答”
        不一致而失败。只要数据库记录与应答文件里的初始值不同就会这样，也就是只要有人在主机上改过白名单
        （2026-12-21 生产上如此：改过名单之后升级被回退，原因还被 compose 的进度行挤出屏幕）。
        """
        before = {key: self.values.get(key) for key in self.RECORDED_POLICY_KEYS}
        try:
            self._render(lock)
        finally:
            for key, value in before.items():
                if value is None: self.values.pop(key, None)
                else: self.values[key] = value

    def _render(self, lock):
        # 网络访问白名单以数据库记录为准（只能在主机上用 set-access-policy 修改）；应答文件里的值只是
        # 全新部署的初始值。全新部署此时还没有数据库，直接使用应答文件。
        recorded = self.recorded_access_policy()
        if recorded and recorded.get("recorded"): self._apply_access_policy(self.values, recorded)
        required = ("SFSS_RELEASE_ID", "SFSS_ADMIN_SOURCE_CIDRS", "SFSS_YARA_RULES")
        for name in required:
            if not self.values.get(name) or re.search(r"CHANGE-ME|REPLACE_WITH", self.values[name]):
                raise ValueError(f"real deployment value is required: {name}")
        # 引导管理员可以留空（推荐）：域用户不会自动成为平台管理员，管理员只有主机上用 admin-password 创建的本地 admin。
        bootstrap = [value.strip() for value in self.values.get("SFSS_BOOTSTRAP_ADMINS", "").split(",") if value.strip()]
        if any(re.search(r"CHANGE-ME|REPLACE_WITH", value) or
               not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._@+-]{0,127}", value) for value in bootstrap):
            raise ValueError("SFSS_BOOTSTRAP_ADMINS must be empty or a comma-separated list of identity provider usernames")
        allowed_cidrs = [str(ipaddress.ip_network(value.strip())) for value in self.values["SFSS_ADMIN_SOURCE_CIDRS"].split(",")]
        if any(ipaddress.ip_network(value).prefixlen == 0 for value in allowed_cidrs):
            raise ValueError("management source allowlist must not include all IPv4 or IPv6 sources")
        source = parse_env(REPO / "deploy" / self.profile["env_example"])
        # 样例里的连接器设置只是占位：接没接连接器由应答文件决定（relay_enabled），这里先全部去掉
        source = {key: value for key, value in source.items() if not key.startswith("SFSS_APPROVAL_RELAY_")}
        backend = self.values.get("SFSS_AUTH_BACKEND", "")
        if backend != "oidc":
            # LDAP 认证已移除：生产登录统一经 Keycloak SSO
            raise ValueError("SFSS_AUTH_BACKEND must be oidc (Keycloak SSO); LDAP authentication was removed")
        relay = self.relay_enabled()
        if self.direction == "bidirectional" and not self.accepts_unified_fault_domain():
            # 两个方向共用一个核心、扫描器、队列和数据库：放弃双系统的故障域隔离必须是一个显式的决定，
            # 写在经过审阅的应答文件里（随配置封存）。核心启动时还会再查一遍；这里让它在渲染时就报清楚。
            raise ValueError("a bidirectional deployment merges both transfer directions into one fault domain; the answers "
                             "file must accept that explicitly (SFSS_ACCEPT_UNIFIED_FAULT_DOMAIN=yes)")
        fixed = {"SFSS_ENVIRONMENT":"production", "SFSS_DEPLOYMENT_MODE":self.direction,
                 "SFSS_AUTH_BACKEND":backend,
                 "SFSS_DEV_TOKENS_ENABLED":"false", "SFSS_LOCAL_CREDENTIALS":"", "SFSS_ALLOW_LOCAL_APPROVAL":"false",
                 "SFSS_ALLOW_BASIC_AUTH":"false", "SFSS_REQUIRE_TRUSTED_PROXY":"true", "SFSS_REQUIRE_FORWARDED_HTTPS":"true",
                 "SFSS_TRUSTED_ZONE_PROXY_CIDRS":"127.0.0.1/32,::1/128", "SFSS_SCANNERS":"clamav,yara",
                 "SFSS_CLAMAV_CONFIG_FILE":"/etc/sfss/clamd.conf",
                 "SFSS_DATA_DIR":self.data_dir, "SFSS_CLAMAV_HOST":self.values["CLAMAV_ADDRESS"],
                 "SFSS_MANIFEST_HMAC_KEY_FILE":self.secrets_dir + "/manifest-hmac",
                 # 审批邮件口令文件的路径随方向变化（核心的缺省值是入站路径）；入站时与缺省值相同，指纹不变。
                 "SFSS_SMTP_PASSWORD_FILE":self.secrets_dir + "/smtp-password",
                 **(self.relay_settings() if relay else {}),
                 # 核心只信任这一份信任包：锁定镜像的系统根证书 + 运维批准的企业 CA。
                 "SSL_CERT_FILE":"/etc/sfss/core-ca-bundle.pem"}
        for key, value in fixed.items():
            if key in self.values and self.values[key] != value:
                raise ValueError(f"deployment invariant cannot be overridden: {key}")
        source.update({key:value for key,value in self.values.items() if key.startswith("SFSS_")})
        # 引导管理员只来自应答文件（没填就是空）：环境示例里的占位账号不能因为应答里没有这一项而成为引导管理员
        # （2026-12 的安全审计）。
        source["SFSS_BOOTSTRAP_ADMINS"] = ",".join(bootstrap)
        source.update(fixed)
        sso = self.sso_settings()
        if str(source.get("SFSS_SSO_ALLOW_INSECURE_ENDPOINT", "")).lower() in {"1", "true", "yes"}:
            raise ValueError("SFSS_SSO_ALLOW_INSECURE_ENDPOINT must not be enabled: the identity provider must be reached over HTTPS")
        if source.get("SFSS_STORAGE_BACKEND") == "s3":
            for key in ("SFSS_S3_ENDPOINT_URL", "SFSS_S3_ACCESS_KEY_FILE", "SFSS_S3_SECRET_FILE"):
                if not source.get(key):
                    raise ValueError(f"S3 storage backend requires {key}")
        yara = regular(self.values["SFSS_YARA_RULES"])
        # 原子替换：重复渲染时目标已是只读，直接覆盖会被拒绝。
        staged = self.config / (".production-" + uuid.uuid4().hex)
        shutil.copyfile(yara, staged)
        os.chmod(staged, 0o444)
        os.replace(staged, self.config / "production.yar")
        source.update({"SFSS_EXPECTED_PYTHON_VERSION":lock["python"], "SFSS_EXPECTED_CONFIG_SHA256":"0"*64,
                       "SFSS_YARA_RULES":"/etc/sfss/rules/production.yar", "SFSS_YARA_RULES_SHA256":sha(yara),
                       "SFSS_ADMIN_SOURCE_CIDRS":",".join(allowed_cidrs)})
        # 原始密钥值永远不进应答文件。连接器设置只有出站部署、且接了连接器时才认：地址、超时、时间窗来自应答，
        # 文件路径与摘要由部署包决定；应答里自带的路径或摘要与部署包的不一致时按“不可覆盖”拒绝。
        for key in source:
            if key == "SFSS_MANIFEST_HMAC_KEY" or (key.startswith("SFSS_APPROVAL_RELAY_") and not (relay and key in RELAY_SETTINGS)):
                raise ValueError(f"unsupported {self.direction} setting: {key}")
        self.write_core(source)
        # 门户的对外域名（可选）：只改写 nginx 的 server_name；证书与 SSO 回调仍以 answers 为准。
        callback_hosts = {urlparse(uri).hostname.lower() for uri in sso["redirect_uris"]}
        hostnames = {}
        for role in ("green", "red", "admin"):
            hostname = self.values.get(role.upper() + "_HOSTNAME", "").strip().lower()
            if hostname:
                _landing_hostname(hostname, role.upper() + "_HOSTNAME")
                if hostname not in callback_hosts:
                    raise ValueError(f"{role.upper()}_HOSTNAME must be the host of one SFSS_SSO_REDIRECT_URIS entry")
            hostnames[role] = hostname
        if sso["issuer_host"] in set(hostnames.values()) | ({self.values.get("LANDING_DOMAIN", "").strip().lower()} - {""}):
            raise ValueError("the identity provider hostname must differ from every portal and landing hostname")
        header = NGINX_HTTP_HEADER
        for role in ("blue", "green", "red", "admin"):
            original = self.profile["blue_template"] if role == "blue" else role + self.profile["template_suffix"]
            content = (REPO / "deploy" / "nginx" / original).read_text()
            content = content.replace("listen 443 ssl http2;", "listen 8443 ssl http2;")
            content = content.replace(self.run_dir + "/sfss.sock", self.run_dir + "/core.sock")
            if hostnames.get(role):
                content = content.replace(f"server_name {role}{self.profile['portal_suffix']};",
                                          f"server_name {hostnames[role]};")
                if f"server_name {hostnames[role]};" not in content:
                    raise ValueError(f"gateway template no longer has a single expected server_name: {role}")
            replacements = {f"{role}-fullchain.pem":"server.pem", f"{role}-key.pem":"server-key.pem",
                            "blue-fullchain.pem":"server.pem", "blue-key.pem":"server-key.pem",
                            "zone-gateway-ca.pem":"client-ca.pem", "zone-gateway-ca.crl.pem":"client-ca.crl.pem"}
            for before, after in replacements.items():
                content = content.replace(before, after)
            if role == "admin":
                content = content.replace("allow 10.20.10.0/24;", "\n".join(f"allow {cidr};" for cidr in allowed_cidrs))
            if role in ("green", "red"):
                networks = self.portal_access_networks(role)
                if networks:
                    # 紧跟 listen 之后、在任何 location 之前：server 级的 allow / deny 被所有没有自带规则的 location 继承。
                    anchor = content.find("\n    listen 8443 ssl http2;\n")
                    if anchor < 0:
                        raise ValueError(f"gateway template has no TLS listener to guard: {role}")
                    end = anchor + len("\n    listen 8443 ssl http2;\n")
                    content = content[:end] + self._portal_access_block(networks) + content[end:]
            (self.config / f"{role}.conf").write_text(header + content + "\n}\n")
            if role != "blue":
                inc = (REPO / "deploy" / "nginx" / f"{self.proxy_prefix}-{role}-proxy.inc").read_text()
                inc = inc.replace(f"proxy_pass https://{self.blue_common_name}:8443;",
                                  "proxy_pass https://" + self.values["BLUE_ADDRESS"] + ":8443;")
                inc = inc.replace(f"{role}-gateway-client.pem", "client.pem").replace(f"{role}-gateway-client-key.pem", "client-key.pem")
                # 门户可发布在任意宿主机端口：必须把浏览器的原始 Host（含端口）交给核心，
                # 否则 SSO 回调地址会丢失端口，与登记的回调地址不一致，Keycloak 拒绝登录。
                if inc.count("proxy_set_header X-Forwarded-Host $host;") != 1:
                    raise ValueError(f"gateway template must forward the original Host exactly once: {role}")
                inc = inc.replace("proxy_set_header X-Forwarded-Host $host;", "proxy_set_header X-Forwarded-Host $http_host;")
                (self.config / f"{self.proxy_prefix}-{role}-proxy.inc").write_text(inc)
        self.render_landing()
        clamd = (REPO / "deploy" / "clamav" / "clamd.conf.example").read_text()
        clamd = clamd.replace("User clamav", "# Already runs as UID10001").replace("TCPAddr 127.0.0.1", "TCPAddr 0.0.0.0")
        (self.config / "clamd.conf").write_text(clamd.replace("SelfCheck 600", "SelfCheck 30"))
        (self.config / "updater-freshclam.conf").write_text("DatabaseDirectory /var/lib/clamav\nDatabaseOwner sfss\nDatabaseMirror database.clamav.net\nDNSDatabaseInfo current.cvd.clamav.net\nScriptedUpdates yes\nTestDatabases yes\nConnectTimeout 20\nReceiveTimeout 120\n")
        # 区域网关的入口脚本（nginx + 心跳循环）：放进配置目录，由 compose 只读挂进 green/red/admin 容器。
        shutil.copyfile(HERE / "gateway-entrypoint.sh", self.config / "gateway-entrypoint.sh")
        for path in self.config.iterdir():
            if path.name not in HOST_ONLY_CONFIG:
                os.chmod(path, 0o644)

    def write_core(self, values):
        (self.config / "core.env").write_text("".join(f"{key}={value}\n" for key,value in sorted(values.items())))
        os.chmod(self.config / "core.env", 0o600)

    def prepare(self):
        lock = self.lock()
        if any((self.state / child).exists() for child in ("data", "socket", "clamdb", "scanner-tmp", "updater-socket", "tls")):
            raise ValueError("prepare is fresh-only; existing paths require offline review, never automatic permission repair")
        tls = Path(self.values["HOST_TLS_DIR"])
        for role, names in self.tls_files().items():
            for name in names:
                regular(tls / role / name)
        self.render(lock)
        for role, names in self.tls_files().items():
            destination = self.state / "tls" / role
            destination.mkdir(parents=True, mode=0o755)
            destination.chmod(0o755)          # 网关以服务账号运行，必须能进入该目录；不受调用方文件掩码影响
            for name in names:
                copy_key(regular(tls / role / name), destination / name, 0o400 if "key" in name else 0o444)
        secrets_existed = self.secrets.exists()
        self.secrets.mkdir(parents=True, exist_ok=True, mode=0o700)
        script = '''import os,secrets,stat
from pathlib import Path
for name,mode in (("data",0o700),("socket",0o750),("clamdb",0o700),("scanner-tmp",0o700),("updater-socket",0o700),("s3-data",0o700)):
 p=Path("/state")/name; p.mkdir(mode=mode); os.chown(p,10001,10001)
for p in sorted(Path("/state/tls").rglob("*")):
 # 目录必须能被以服务账号运行的网关进入：权限显式设置，不依赖调用方的文件掩码。
 if p.is_dir(): os.chown(p,10001,10001); p.chmod(0o755)
 elif p.is_file(): os.chown(p,10001,10001); p.chmod(0o400 if "key" in p.name else 0o444)
p=Path("/secrets"); s=p.lstat()
if not stat.S_ISDIR(s.st_mode): raise SystemExit("secret directory is not real")
if SECRETS_EXISTED and (s.st_uid!=10001 or s.st_gid!=10001 or stat.S_IMODE(s.st_mode)!=0o700): raise SystemExit("existing secret directory metadata invalid; never repaired")
for child in p.iterdir():
 s=child.lstat()
 if not stat.S_ISREG(s.st_mode) or s.st_uid!=10001 or s.st_gid!=10001 or stat.S_IMODE(s.st_mode) not in (0o400,0o600): raise SystemExit("existing secret ownership/mode invalid; never repaired")
f=p/"manifest-hmac"
try: fd=os.open(f,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
except FileExistsError: pass
else:
 os.write(fd,secrets.token_hex(64).encode()+b"\\n"); os.fchown(fd,10001,10001); os.fsync(fd); os.close(fd)
for name in ("s3-access-key","s3-secret"):
 f=p/name
 try: fd=os.open(f,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
 except FileExistsError: continue
 os.write(fd,secrets.token_hex(32).encode()+b"\\n"); os.fchown(fd,10001,10001); os.fsync(fd); os.close(fd)
if not SECRETS_EXISTED: os.chown(p,10001,10001); p.chmod(0o700)
f=p/"sso-client-secret"
secret=Path("/sso-client-secret-source").read_bytes().strip()
try: fd=os.open(f,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
except FileExistsError:
 with open(f,"rb") as existing:
  if existing.read().strip()!=secret: raise SystemExit("sso-client-secret differs from the reviewed answers; rotate it through change control")
else:
 os.write(fd,secret+b"\\n"); os.fchown(fd,10001,10001); os.fsync(fd); os.close(fd)
if RELAY:
 # 审批连接器链路：两把不同的 HMAC 密钥各生成一次；三个 PEM 取自应答文件（已校验是普通文件），已存在时必须一致。
 for name in ("approval-submit-hmac","approval-callback-hmac"):
  f=p/name
  try: fd=os.open(f,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
  except FileExistsError: continue
  os.write(fd,secrets.token_hex(64).encode()+b"\\n"); os.fchown(fd,10001,10001); os.fsync(fd); os.close(fd)
 for name in ("approval-relay-ca.pem","approval-relay-client.pem","approval-relay-client-key.pem"):
  data=(Path("/approval-relay")/name).read_bytes()
  f=p/name
  try: fd=os.open(f,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
  except FileExistsError:
   with open(f,"rb") as existing:
    if existing.read()!=data: raise SystemExit(name+" differs from the reviewed answers; rotate it through change control")
  else:
   os.write(fd,data); os.fchown(fd,10001,10001); os.fsync(fd); os.close(fd)
'''
        secret_source = self.sso_settings()["secret_source"]
        relay = self.relay_enabled()
        script = script.replace("SECRETS_EXISTED", repr(secrets_existed)).replace("RELAY", repr(relay))
        relay_mounts = [item for key, name in RELAY_FILES.items() for item in
                        ("--mount", f"type=bind,src={regular(self.values[key])},dst=/approval-relay/{name},readonly")] if relay else []
        run(["docker", "run", "--rm", "--network", "none", "--read-only", "--user", "0:0", "--cap-drop", "ALL",
             "--cap-add", "CHOWN", "--cap-add", "FOWNER", "--cap-add", "DAC_OVERRIDE",
             "--security-opt", "no-new-privileges:true", "--mount", f"type=bind,src={self.state},dst=/state",
             "--mount", f"type=bind,src={self.secrets},dst=/secrets",
             "--mount", f"type=bind,src={secret_source},dst=/sso-client-secret-source,readonly", *relay_mounts,
             lock["PYTHON_IMAGE"], "python", "-c", script])
        # Copy the reviewed image's bundled signatures once into the fresh persistent tree.
        run(["docker", "run", "--rm", "--network", "none", "--read-only", "--user", "0:0", "--cap-drop", "ALL",
             "--cap-add", "CHOWN", "--cap-add", "FOWNER", "--cap-add", "DAC_OVERRIDE", "--entrypoint", "sh",
             "--mount", f"type=bind,src={self.state / 'clamdb'},dst=/signatures", lock["CLAMAV_IMAGE"], "-ec",
             "cp /var/lib/clamav/*.cvd* /signatures/; chown 10001:10001 /signatures/*; chmod 0600 /signatures/*"])
        self.write_ca_bundle(lock)
        return {"status":"ok", "operation":"prepare", "state":str(self.state), "fresh":True, "auth_backend":"oidc"}

    def write_ca_bundle(self, lock):
        """核心容器使用的唯一信任包：锁定镜像自带的系统根证书，加上运维批准的企业 CA。

        企业 CA 由 TRUSTED_CA_FILE 指定（PEM，可含根与中间 CA），核心据此校验 Keycloak 的
        HTTPS 证书。未指定时信任包与镜像默认完全一致。
        """
        base = run(["docker", "run", "--rm", "--network", "none", "--read-only", "--user", "10001:10001",
                    "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", lock["PYTHON_IMAGE"],
                    "cat", "/etc/ssl/certs/ca-certificates.crt"], capture=True)
        certificates = base.count("-----BEGIN CERTIFICATE-----")
        if certificates < 10 or base.count("-----END CERTIFICATE-----") != certificates:
            raise ValueError("the locked Python image does not carry the expected system CA bundle")
        parts = [base]
        extra = self.values.get("TRUSTED_CA_FILE", "").strip()
        if extra:
            if not Path(extra).is_absolute():
                raise ValueError("TRUSTED_CA_FILE must be an absolute path")
            text = regular(Path(extra)).read_text()
            count = text.count("-----BEGIN CERTIFICATE-----")
            if not 1 <= count <= 50 or text.count("-----END CERTIFICATE-----") != count:
                raise ValueError("TRUSTED_CA_FILE must be a PEM bundle of 1-50 certificates")
            parts.append(text.strip())
        target = self.config / "core-ca-bundle.pem"
        temporary = self.config / (".core-ca-bundle-" + uuid.uuid4().hex)
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(descriptor, "w") as stream:
            stream.write("\n".join(parts) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
        target.chmod(0o644)                 # 核心以服务账号读取；不受调用方文件掩码影响

    def build(self):
        lock = self.lock()
        release = self.values.get("SFSS_RELEASE_ID", "")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", release) or "CHANGE-ME" in release:
            raise ValueError("valid release ID required before build")
        if (self.state / "data" / "sfss.db").exists():
            raise ValueError("build requires a fresh release state tree; existing deployment must retain its immutable image")
        tag = self.profile["project"] + ":" + release.lower()
        run(["docker", "build", "--build-arg", f"PYTHON_IMAGE={lock['PYTHON_IMAGE']}", "-t", tag,
             "-f", HERE / "Dockerfile.core", REPO])
        lock["CORE_IMAGE"] = run(["docker", "image", "inspect", tag, "--format", "{{.Id}}"], capture=True)
        lock["CORE_IMAGE_ID"] = lock["CORE_IMAGE"]
        updater_tag = self.profile["image_prefix"] + "-updater:" + release.lower()
        updater_iid = self.config / (".updater-iid-" + uuid.uuid4().hex)
        try:
            run(["docker", "build", "--build-arg", f"CLAMAV_IMAGE={lock['CLAMAV_IMAGE']}",
                 "--iidfile", updater_iid, "-t", updater_tag, "-f", HERE / "Dockerfile.updater", REPO])
            updater_image = updater_iid.read_text().strip()
            if not PIN.fullmatch(updater_image):
                raise ValueError("updater build returned an invalid immutable image ID")
            observed = run(["docker", "image", "inspect", updater_tag, "--format", "{{.Id}}"], capture=True)
            if observed != updater_image:
                raise ValueError("updater image tag changed after build")
            lock["UPDATER_IMAGE"] = updater_image
            lock["UPDATER_IMAGE_ID"] = updater_image
        finally:
            updater_iid.unlink(missing_ok=True)
        lock["release_id"] = release
        lock["source_sha256"] = self.build_source_sha256()
        self.save_lock(lock)
        return {"status":"ok", "operation":"build", "image":lock["CORE_IMAGE"], "updater_image":lock["UPDATER_IMAGE"], "python":lock["python"]}

    @staticmethod
    def build_source_sha256():
        artifacts = [path for path in (REPO / "src").rglob("*") if path.is_file() and "__pycache__" not in path.parts]
        artifacts += [REPO / "requirements-production.txt", HERE / "Dockerfile.core", HERE / "core-entrypoint.py",
                      HERE / "Dockerfile.core.dockerignore", HERE / "Dockerfile.updater", HERE / "Dockerfile.updater.dockerignore"]
        return hashlib.sha256(b"".join(path.relative_to(REPO).as_posix().encode() + bytes.fromhex(sha(path))
            for path in sorted(artifacts))).hexdigest()

    RELEASE_TAGS = "sfss-release"       # 打包时给每个镜像加的唯一标签前缀，导入后按它找到镜像

    @staticmethod
    def image_fingerprint(document):
        """镜像的内容指纹：系统、架构、构建时间、配置与各层摘要。镜像 ID 的含义随存储引擎而变
        （传统存储取配置摘要，containerd 镜像存储取清单摘要），跨主机只能按内容比对。"""
        content = {key: document.get(key) for key in ("Os", "Architecture", "Created", "Config", "RootFS")}
        return hashlib.sha256(json.dumps(content, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    def inspected(self, reference):
        result = subprocess.run(["docker", "image", "inspect", str(reference)], capture_output=True, text=True, env=docker_environment())
        if result.returncode:
            raise ValueError(f"image is not available locally: {reference}")
        return json.loads(result.stdout)[0]

    @classmethod
    def release_images(cls, lock):
        names = ["PYTHON_IMAGE", "NGINX_IMAGE", "CLAMAV_IMAGE", "CORE_IMAGE", "UPDATER_IMAGE"]
        return names + (["S3_IMAGE"] if "S3_IMAGE" in lock else [])

    def export_release(self, output):
        """构建机：导出已批准的镜像锁与全部镜像的归档。按标签导出——没有标签的镜像在归档的 OCI 索引里
        无法区分，对方的导入器只会导入其中一个。"""
        # prepare 尚未在构建机上运行（core.env 不存在），不能做渲染整个编排文件的核对；构建产物在这里单独检查。
        lock = self.lock()
        for name in ("CORE_IMAGE", "UPDATER_IMAGE"):
            if not PIN.fullmatch(lock.get(name, "")):
                raise ValueError(f"unlocked image: {name}; run build first")
        output = Path(output)
        if (not output.is_absolute() or output.resolve() != output or not outside(output, self.state)
                or not outside(output, self.secrets) or not outside(output, REPO)):
            raise ValueError("--output must be an absolute directory outside the state, secrets and source trees")
        if (output / "images.lock.json").exists() or (output / "images.tar").exists():
            raise ValueError("--output already holds a release; use a new directory")
        output.mkdir(parents=True, exist_ok=True, mode=0o700)
        for name in self.release_images(lock):
            document = self.inspected(lock[name])
            if document["Id"] != lock.get(name + "_ID"):
                raise ValueError(f"local image identity changed: {name}")
            reference = f"{self.RELEASE_TAGS}/{name[:-len('_IMAGE')].lower()}:{self.values['SFSS_RELEASE_ID'].lower()}"
            run(["docker", "tag", document["Id"], reference])
            lock[name + "_REF"] = reference
            lock[name + "_FINGERPRINT"] = self.image_fingerprint(document)
        run(["docker", "save", "-o", str(output / "images.tar"), *(lock[name + "_REF"] for name in self.release_images(lock))])
        (output / "images.lock.json").write_text(json.dumps(lock, sort_keys=True, indent=2) + "\n")
        return {"status":"ok", "operation":"export-release", "output":str(output),
                "images":{name: lock[name + "_REF"] for name in self.release_images(lock)},
                "lock_sha256":sha(output / "images.lock.json")}

    def import_image_lock(self, path, expected_sha256):
        if (self.state / "data").exists():
            raise ValueError("image lock import requires a fresh state tree")
        content = regular(path).read_bytes()
        if hashlib.sha256(content).hexdigest() != expected_sha256:
            raise ValueError("release image lock SHA-256 mismatch")
        lock = json.loads(content)
        if not isinstance(lock, dict) or lock.get("format") != 1:
            raise ValueError("unsupported release image lock format")
        if lock.get("release_id") != self.values["SFSS_RELEASE_ID"] or lock.get("source_sha256") != self.build_source_sha256():
            raise ValueError("release ID or build inputs differ from the approved image lock")
        if not re.fullmatch(r"\d+\.\d+\.\d+", str(lock.get("python", ""))):
            raise ValueError("release image lock has no exact Python version")
        images = self.release_images(lock)
        if bool(self.values.get("S3_IMAGE_SOURCE")) != ("S3_IMAGE" in lock):
            raise ValueError("S3 image selection differs from the approved image lock")
        loaded = {}
        for name in images:
            if name not in ("CORE_IMAGE", "UPDATER_IMAGE") and (not lock.get(name + "_SOURCE") or
                    lock[name + "_SOURCE"] != self.values.get(name + "_SOURCE")):
                raise ValueError(f"{name}_SOURCE differs from the approved image lock")
            reference, fingerprint = lock.get(name + "_REF"), lock.get(name + "_FINGERPRINT")
            if not isinstance(reference, str) or not reference or not re.fullmatch(r"[0-9a-f]{64}", str(fingerprint)):
                raise ValueError(f"release image lock has no fingerprint for {name}")
            document = self.inspected(reference)
            if self.image_fingerprint(document) != fingerprint:
                raise ValueError(f"loaded image content differs from the release: {name}")
            loaded[name] = document
        # 全部核对通过后才改写：本机的镜像 ID 是本机的不可变引用，运行期据此发现镜像被替换。
        for name, document in loaded.items():
            lock[name + "_RELEASE_ID"] = lock.get(name + "_ID")
            lock[name] = lock[name + "_ID"] = document["Id"]
            self.save_lock(lock)
        return {"status":"ok", "operation":"import-image-lock", "release_id":lock["release_id"],
                "images":{name: document["Id"] for name, document in loaded.items()}}

    # ---- 原地升级：换发布包，不重置数据 ------------------------------------------------------------
    # 只有核心与更新器镜像可以换。基础镜像、容器编排、数据库结构都必须与已部署的发布包一致，否则“数据目录能不能
    # 原样沿用”无法由工具保证——这样的发布包仍然走全新部署。数据目录、秘密与证书在原地升级中不被改动。

    SCHEMA_PROBE = "from sfss.db import Store; print(Store.SCHEMA_VERSION)"

    def image_schema_version(self, image):
        """镜像里应用的数据库结构版本。结构一旦被新版本迁移，旧版本就不能再接管同一个数据目录。"""
        try:
            version = run(["docker", "run", "--rm", "--network", "none", "--read-only", "--user", "10001:10001",
                           "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--entrypoint", "python",
                           image, "-c", self.SCHEMA_PROBE], capture=True)
        except subprocess.CalledProcessError as exc:
            raise ValueError(f"the application in the image does not start: {image}") from exc
        if not re.fullmatch(r"[0-9]+", version):
            raise ValueError("the application in the image does not report a database schema version")
        return int(version)

    def upgrade_release(self, path, expected_sha256, backup_output=None):
        """原地升级：把已部署的核心与更新器换成新发布包里的镜像；数据目录、秘密与证书原样保留。

        必须从新发布包自己的工具目录执行（源码摘要与新锁一致）。调用方（stack.sh upgrade-release）负责停服、
        启动与验证，以及新版本启动后没有通过验证时的回退。这里在任何改动之前先做停机备份并留一份配置快照；
        改动之后若有一步失败，就地恢复成快照的样子再报错。
        顺序：核对 → 停机备份 → 快照 → 换镜像锁与应答文件里的发布编号 → 重新渲染 → 重新封存 → 审计 → 预检。
        """
        current = self.lock(core=True)
        self.offline()
        content = regular(path).read_bytes()
        if hashlib.sha256(content).hexdigest() != expected_sha256:
            raise ValueError("release image lock SHA-256 mismatch")
        release = json.loads(content)
        if not isinstance(release, dict) or release.get("format") != 1:
            raise ValueError("unsupported release image lock format")
        reasons = []
        new_id = str(release.get("release_id", ""))
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", new_id) or "CHANGE-ME" in new_id:
            reasons.append("the new release has no valid release ID")
        elif new_id == current.get("release_id"):
            reasons.append(f"{new_id} is already the installed release")
        if release.get("source_sha256") != self.build_source_sha256():
            reasons.append("this kit was not built from the new release's source; run the new release's own kit")
        for name in ("PYTHON_IMAGE", "NGINX_IMAGE", "CLAMAV_IMAGE", "S3_IMAGE"):
            if (name in current) != (name in release):
                reasons.append(f"{name} is selected in only one of the two releases")
            elif name in current:
                installed = current.get(name + "_FINGERPRINT") or self.image_fingerprint(self.inspected(current[name]))
                if installed != release.get(name + "_FINGERPRINT"):
                    reasons.append(f"{name} differs between the installed and the new release "
                                   "(an in-place upgrade changes the core and the updater only)")
        try:
            sealed = json.loads(regular(self.config / "deployment.lock.json").read_text())
        except (OSError, ValueError) as exc:
            raise ValueError("the installed configuration has no readable seal; deploy first") from exc
        if sealed.get("compose.yaml") != sha(HERE / "compose.yaml"):
            reasons.append("compose.yaml differs between the installed and the new release")
        loaded = {}
        for name in ("CORE_IMAGE", "UPDATER_IMAGE"):
            reference, fingerprint = release.get(name + "_REF"), release.get(name + "_FINGERPRINT")
            if not isinstance(reference, str) or not reference or not re.fullmatch(r"[0-9a-f]{64}", str(fingerprint)):
                reasons.append(f"the new release image lock has no fingerprint for {name}")
                continue
            try:
                document = self.inspected(reference)
            except ValueError as exc:
                reasons.append(str(exc))
                continue
            if self.image_fingerprint(document) != fingerprint:
                reasons.append(f"the loaded image content differs from the new release: {name}")
                continue
            loaded[name] = document
        if "CORE_IMAGE" in loaded:
            try:
                before, after = (self.image_schema_version(image) for image in (current["CORE_IMAGE"], loaded["CORE_IMAGE"]["Id"]))
            except (OSError, ValueError, subprocess.CalledProcessError) as exc:
                # 读不出结构版本（例如镜像里的应用根本起不来）同样是不能原地安装的原因，与其余原因一起列出，
                # 不让一次异常盖掉已经查到的其它原因。
                reasons.append(f"the database schema version of a core image could not be read ({exc})")
            else:
                if before != after:
                    reasons.append(f"the database schema changes from version {before} to {after}; that needs a fresh deployment")
        if reasons:
            raise ValueError("this release cannot be installed in place: " + "; ".join(reasons))

        # 停机备份先于任何改动：核心已停止，导出的是一致的状态。
        if not backup_output:
            stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            backup_output = f"{self.profile['backup_dir']}/upgrade-{current['release_id']}-{new_id}-{stamp}.tar"
        backup = self.export("backup", backup_output)
        snapshot = self.state / "changes" / ("upgrade-" + uuid.uuid4().hex)
        snapshot.mkdir(parents=True, mode=0o700)
        shutil.copytree(self.config, snapshot / "config")
        shutil.copyfile(regular(self.answers_path), snapshot / "answers.env")
        os.chmod(snapshot / "answers.env", 0o600)
        updated = dict(current)
        for name, document in loaded.items():
            # 与导入镜像锁相同：本机镜像 ID 是本机的不可变引用，构建机的 ID 留在 *_RELEASE_ID 里备查。
            updated[name + "_RELEASE_ID"] = release.get(name + "_ID")
            updated[name] = updated[name + "_ID"] = document["Id"]
            updated[name + "_REF"] = release[name + "_REF"]
            updated[name + "_FINGERPRINT"] = release[name + "_FINGERPRINT"]
        updated["release_id"], updated["source_sha256"] = new_id, release["source_sha256"]
        try:
            self.write_release_id(new_id)
            self.save_lock(updated)
            self.render(updated)
            self.fingerprint()
            self.admin("record-release-change", "--data-dir", self.data_dir, "--action", "upgraded",
                       "--previous", current["release_id"], "--release", new_id, "--backup-sha256", backup["sha256"])
            preflight = self.preflight()
            if preflight.get("status") != "ok" or not preflight.get("production_candidate"):
                raise ValueError("production preflight did not approve the new release: "
                                 + ", ".join(preflight.get("failed_checks") or ["unknown"]))
        except (OSError, ValueError, subprocess.CalledProcessError) as exc:
            self.restore_release_files(snapshot, exc)
        return {"status":"ok", "operation":"upgrade-release", "previous":current["release_id"], "release":new_id,
                "images":{name: document["Id"] for name, document in loaded.items()},
                "backup":backup, "snapshot":str(snapshot), "preflight":preflight}

    def write_release_id(self, release_id):
        """应答文件里的发布编号与新镜像锁保持一致：只改这一行，文件的权限与属主不变。"""
        path = self.answers_path
        text = path.read_text(encoding="utf-8")
        pattern = r"(?m)^SFSS_RELEASE_ID=.*$"
        if len(re.findall(pattern, text)) != 1:
            raise ValueError("SFSS_RELEASE_ID is missing or ambiguous in the answers file")
        status = path.stat()
        temporary = path.with_name(path.name + ".upgrade-tmp")
        temporary.write_text(re.sub(pattern, "SFSS_RELEASE_ID=" + release_id, text), encoding="utf-8")
        os.chmod(temporary, status.st_mode & 0o777)
        os.chown(temporary, status.st_uid, status.st_gid)
        os.replace(temporary, path)
        self.values["SFSS_RELEASE_ID"] = release_id

    def restore_release_files(self, snapshot, cause=None):
        """把配置目录与应答文件恢复成升级前快照的样子。

        给出 cause 时用于升级中途失败：恢复后抛出说明原因的异常。不给出时用于新版本启动后的回退，
        返回恢复中遇到的问题（空列表表示全部恢复）；两处都不吞掉回退本身的问题。
        """
        snapshot = Path(snapshot)
        problems = []
        try:
            kept = {path.name for path in (snapshot / "config").iterdir()}
            for path in self.config.iterdir():
                if path.is_file() and path.name not in kept: path.unlink()      # 新发布包多渲染出来的文件
            for name in sorted(kept):
                shutil.copyfile(snapshot / "config" / name, self.config / name)
        except OSError as exc:
            problems.append(f"configuration rollback failed: {exc}")
        try:
            shutil.copyfile(snapshot / "answers.env", self.answers_path)
            self.values["SFSS_RELEASE_ID"] = json.loads((snapshot / "config" / "images.lock.json").read_text())["release_id"]
        except (OSError, ValueError, KeyError) as exc:
            problems.append(f"answers rollback failed: {exc}")
        if cause is not None:
            state = "; ".join(problems) if problems else "the previous release is installed again"
            raise ValueError(f"release upgrade failed and was rolled back ({state}); snapshot: {snapshot}; cause: {cause}") from cause
        return problems

    def rollback_release(self, snapshot):
        """新版本启动后没有通过验证：恢复升级前的镜像锁、已渲染配置和应答文件，由调用方启动上一个发布包。

        只适用于数据库结构没有变化的原地升级（本工具只做这种升级）：数据目录在升级前后是同一个，上一个发布包
        可以直接接管。升级留下的审计记录保留，并再记一条回退；审计写不进去时不耽误恢复，如实报告。
        """
        snapshot = Path(snapshot)
        if (not snapshot.is_dir() or not snapshot.name.startswith("upgrade-") or self.state / "changes" not in snapshot.parents
                or not (snapshot / "config" / "images.lock.json").is_file()):
            raise ValueError("rollback needs the snapshot directory reported by upgrade-release")
        installed = json.loads(regular(self.config / "images.lock.json").read_text()).get("release_id")
        previous = json.loads((snapshot / "config" / "images.lock.json").read_text()).get("release_id")
        self.compose("stop", "core")
        self.offline()
        problems = []
        try:
            self.admin("record-release-change", "--data-dir", self.data_dir, "--action", "rolled_back",
                       "--previous", str(installed), "--release", str(previous))
        except (OSError, ValueError, subprocess.CalledProcessError) as exc:
            problems.append(f"the rollback is not in the audit log: {exc}")
        problems.extend(self.restore_release_files(snapshot))
        self.lock(core=True)
        return {"status":"rolled back" if not problems else "rolled back with problems", "operation":"rollback-release",
                "previous":installed, "release":previous, "snapshot":str(snapshot), "problems":problems}

    def revoke_local_password(self, username):
        """撤销一个账号的本地口令（此后只能经企业 SSO 登录）。口令表不计入配置指纹，无需重新封存。"""
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._@+-]{0,127}", username or ""):
            raise ValueError("--username must be a single account name")
        self.lock(core=True)
        self.offline()
        return self.admin("revoke-local-password", "--data-dir", self.data_dir, "--username", username)

    def smtp_password(self):
        """把审批邮件的 SMTP 口令写进私有文件 secrets/smtp-password（属主 10001、权限 0400）。

        口令从标准输入读一行（stack.sh smtp-password 在终端里输入两遍后传入）：不经过命令行参数，不在主机上落盘，
        也不进日志或审计。私有目录对宿主不可读，所以经一次性容器以服务账号写入，不在宿主上直接改属主或权限。
        写入是原子的；核心只在真的要发信时才读这个文件，所以不用重启，也不用重新封存（见 configuration_inventory）。
        """
        secret = sys.stdin.buffer.readline().rstrip(b"\r\n")
        # 不接受空格和控制字符：口令里的空格几乎总是输入失误（例如粘贴时带上的），而失败只会表现为登录被拒。
        if not secret or len(secret) > 256 or any(byte < 33 or byte > 126 for byte in secret):
            raise ValueError("the SMTP password must be 1-256 printable ASCII characters without spaces, on a single line")
        if not self.secrets.is_dir():
            raise ValueError("the secrets directory does not exist yet; deploy first")
        self.lock()
        lock = json.loads(self.lock_path.read_text())
        # 口令只为管理台当前配置的那一台邮件服务器设置：文件的第一行记下它，核心只把口令发给这一台。
        endpoint = self.smtp_endpoint()
        script = """import os,stat,sys,tempfile
from pathlib import Path
folder=Path('/secrets'); info=folder.lstat()
if not stat.S_ISDIR(info.st_mode) or info.st_uid!=10001 or stat.S_IMODE(info.st_mode)!=0o700: raise SystemExit("secret directory metadata invalid; never repaired")
secret=sys.stdin.buffer.read()
if secret.endswith(b"\\n"): secret=secret[:-1]
if not secret or len(secret)>256 or any(byte<33 or byte>126 for byte in secret): raise SystemExit("refusing to store an empty, too long or non-printable SMTP password, or one containing spaces")
# 原子替换：核心可能正在读旧文件，不会读到写了一半的内容；目标是符号链接时，换掉的也是链接本身而不是它指向的文件。
handle,temporary=tempfile.mkstemp(dir=folder,prefix=".smtp-password-")
try:
 os.fchmod(handle,0o400)
 os.write(handle,("smtp-endpoint: "+sys.argv[1]+"\\n").encode("utf-8")+secret+b"\\n")
 os.fsync(handle)
 os.close(handle)
 os.replace(temporary,folder/"smtp-password")
except BaseException:
 try: os.unlink(temporary)
 except FileNotFoundError: pass
 raise
descriptor=os.open(folder,os.O_RDONLY|os.O_DIRECTORY); os.fsync(descriptor); os.close(descriptor)
print("ok")
"""
        output = subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", "--read-only", "--user", "10001:10001",
                                 "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                                 "--mount", f"type=bind,src={self.secrets},dst=/secrets",
                                 lock["PYTHON_IMAGE"], "python", "-c", script, endpoint],
                                input=secret + b"\n", check=True, stdout=subprocess.PIPE, env=docker_environment())
        return {"status": "ok", "operation": "smtp-password", "file": "secrets/smtp-password",
                "stored": output.stdout.strip() == b"ok", "endpoint": endpoint}

    def smtp_endpoint(self):
        """管理台「审批流程」页当前配置的邮件服务器（主机:端口）。只读数据库，核心运行时也可以读。"""
        script = ("import sqlite3,json; c=sqlite3.connect('file:%s/sfss.db?mode=ro',uri=True); "
                  "r=c.execute(\"SELECT smtp_host,smtp_port FROM approval_workflows WHERE id=1\").fetchone(); "
                  "print(json.dumps({'host':(r[0] if r else ''),'port':(int(r[1]) if r else 0)}))" % self.data_dir)
        try:
            result = json.loads(self.compose("run", "--rm", "--no-deps", "--entrypoint", "python", "core", "-c", script, capture=True))
        except (ValueError, subprocess.CalledProcessError) as exc:
            raise ValueError("the mail server configured on the console could not be read; deploy first") from exc
        host, port = str(result.get("host") or "").strip(), int(result.get("port") or 0)
        if not re.fullmatch(r"[A-Za-z0-9.\-]{1,253}", host) or not 1 <= port <= 65535:
            raise ValueError("set the mail server on the console first (approval workflow page, e-mail section), then run "
                             "smtp-password again: the password is stored for that server and no other")
        return f"{host.lower()}:{port}"

    def apply_pending_scanner_policy(self):
        script = (f"import sqlite3,json; c=sqlite3.connect('file:{self.data_dir}/sfss.db?mode=ro',uri=True); "
                  "r=c.execute(\"SELECT value FROM system_config WHERE key='clamav_max_files'\").fetchone(); "
                  "print(json.dumps({'max_files':int(r[0]) if r else None}))")
        result = json.loads(self.compose("run", "--rm", "--no-deps", "--entrypoint", "python", "core", "-c", script, capture=True))
        value = result.get("max_files")
        if value is None:
            return
        if type(value) is not int or not 1 <= value <= 200000:
            raise ValueError("pending ClamAV MaxFiles is invalid")
        path = regular(self.config / "clamd.conf")
        content = path.read_text()
        pattern = r"(?m)^MaxFiles [0-9]+$"
        if len(re.findall(pattern, content)) != 1:
            raise ValueError("deployed ClamAV MaxFiles directive is ambiguous")
        replacement = re.sub(pattern, "MaxFiles " + str(value), content)
        if replacement != content:
            self.compose("stop", "clamav")
            # Rewrite the existing bind-mounted inode, with all scanners offline.
            path.write_text(replacement)

    def _wait_clamav_responsive(self, prefix, lock):
        """Wait until clamd answers fast PINGs: compose --wait only proves the
        healthcheck, but the daemon keeps loading its database afterwards and a
        production core must not start against a half-warm scanner."""
        script = ("import os,socket\n"
                  "s=socket.create_connection((os.environ['SFSS_CLAMAV_HOST'],"
                  "int(os.environ.get('SFSS_CLAMAV_PORT','3310'))),10)\n"
                  "s.sendall(b'zPING'+bytes([0]))\n"
                  "print(s.recv(64))\n")
        run([*prefix, "up", "-d", "--pull", "never", "--no-build", "--wait", "--wait-timeout", "360", "clamav"])
        deadline = time.monotonic() + 300
        consecutive = 0
        while consecutive < 3:
            if time.monotonic() > deadline:
                raise ValueError("ClamAV did not answer fast PINGs within 300s; start core later")
            try:
                self.compose("run", "--rm", "--no-deps", "--entrypoint", "python", "core", "-c", script)
                consecutive += 1
            except subprocess.CalledProcessError:
                consecutive = 0
            if consecutive < 3:
                time.sleep(5)

    def _preflight_keep_scanner_warm(self, lock):
        """preflight 的校验清单，但不 force-recreate clamav。

        preflight 每次重建扫描器后立即探测，会撞上病毒库装载窗口（健康检查
        只证明 PING，不证明装载完成），导致冷启动竞态误报。调用方先预热
        （_wait_clamav_responsive），这里直接在热扫描器上执行同一组校验。
        """
        self.offline()
        self.validate_configuration_seal()
        for role in ("blue", "green", "red", "admin") + (("landing",) if self.landing_enabled() else ()):
            self.check_nginx(role, lock)
        try:
            result = self.admin("preflight")
        except subprocess.CalledProcessError as exc:
            # 预检退化时 CLI 以非零码退出并输出 JSON 到 stdout（已被捕获）
            output = getattr(exc, "output", "") or ""
            try:
                start = output.find("{")
                result = json.loads(output[start:]) if start >= 0 else {}
            except ValueError:
                result = {}
            result.setdefault("failed_checks", ["preflight command failed"])
            result["production_candidate"] = False
        return result

    def sso_settings(self):
        """对接独立部署的 Keycloak 所需的输入：issuer、精确的回调地址、客户端密钥文件。

        Keycloak 不在本部署内运行。浏览器与核心经 issuer 访问它；客户端密钥由管理员在
        Keycloak 中生成后导出为宿主机私有文件，prepare 把它复制进部署的秘密目录。
        """
        issuer, issuer_host = _sso_issuer(self.values)
        client_id = self.values.get("SFSS_SSO_CLIENT_ID", "sfss-web").strip()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", client_id):
            raise ValueError("SFSS_SSO_CLIENT_ID is invalid")
        uris = [u.strip() for u in self.values.get("SFSS_SSO_REDIRECT_URIS", "").replace(" ", ",").split(",") if u.strip()]
        parsed = [urlparse(uri) for uri in uris]
        if (not parsed or len(uris) != len(set(uris)) or
                any(url.scheme != "https" or not url.hostname or url.username is not None
                    or url.path != "/v1/auth/sso/callback" or url.params or url.query or url.fragment
                    or "*" in url.netloc or not 0 < (url.port or 443) < 65536 for url in parsed)):
            raise ValueError("SFSS_SSO_REDIRECT_URIS requires distinct exact HTTPS portal callback URLs")
        path = Path(self.values.get("SFSS_SSO_CLIENT_SECRET_SOURCE", "") or "")
        if not path.is_absolute():
            raise ValueError("SFSS_SSO_CLIENT_SECRET_SOURCE must be an absolute path to the client secret exported from Keycloak")
        try:
            descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | os.O_NONBLOCK)
        except OSError as exc:
            raise ValueError("SFSS_SSO_CLIENT_SECRET_SOURCE is unavailable") from exc
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o077 or not 32 <= info.st_size <= 4096:
                raise ValueError("SFSS_SSO_CLIENT_SECRET_SOURCE must be a private regular file (mode 0600, 32-4096 bytes)")
            raw = stream.read(4097)
        try:
            secret = raw.decode("ascii").strip()
        except UnicodeDecodeError as exc:
            raise ValueError("SFSS_SSO_CLIENT_SECRET_SOURCE must contain ASCII text") from exc
        if len(secret) < 32 or any(not 33 <= ord(character) <= 126 for character in secret):
            raise ValueError("SFSS_SSO_CLIENT_SECRET_SOURCE must hold at least 32 printable non-space ASCII characters")
        return {"issuer": issuer, "issuer_host": issuer_host, "client_id": client_id,
                "redirect_uris": uris, "secret_source": path}

    def enable_s3(self, compose_override=None):
        """Switch payload storage to the S3 backend with the full production gate.

        Prerequisites (reviewed answers): S3_IMAGE_SOURCE locked via lock-s3,
        SFSS_STORAGE_BACKEND=s3, SFSS_S3_ENDPOINT_URL, and credential file
        answers pointing inside the deployment secrets directory. Creates the
        four functional buckets, reseals the fingerprint, preflights, then
        recreates core. Existing local payloads are NOT migrated.
        """
        if self.values.get("SFSS_STORAGE_BACKEND") == "s3" and not self.values.get("S3_IMAGE_SOURCE", "").strip():
            raise ValueError("set S3_IMAGE_SOURCE in the answers and run lock-s3 before enabling S3 storage")
        if self.values.get("SFSS_STORAGE_BACKEND") != "s3":
            raise ValueError("set SFSS_STORAGE_BACKEND=s3 in the answers before enabling")
        endpoint = self.values.get("SFSS_S3_ENDPOINT_URL", "").strip()
        if not endpoint.startswith(("http://", "https://")):
            raise ValueError("SFSS_S3_ENDPOINT_URL must be http(s)://")
        if endpoint.startswith("http://") and self.values.get(
                "SFSS_S3_ALLOW_INSECURE_ENDPOINT", "").lower() not in {"1", "true", "yes"}:
            raise ValueError("plaintext http:// S3 endpoint requires SFSS_S3_ALLOW_INSECURE_ENDPOINT=true "
                             "(isolated internal endpoint only; the flag enters the configuration fingerprint)")
        # answers 采用容器内路径约定（与 manifest-hmac 一致）。secrets 目录按治理规则
        # 属主 10001 且 0700，宿主侧不可读，因此存在性/模式校验必须在容器内完成。
        for answer in ("SFSS_S3_ACCESS_KEY_FILE", "SFSS_S3_SECRET_FILE"):
            name = Path(self.values.get(answer, "")).name
            if not name:
                raise ValueError(f"S3 credential file answer is required: {answer}")
        pinned = json.loads(regular(self.lock_path).read_text())
        python_image = pinned.get("PYTHON_IMAGE")
        if not python_image:
            raise ValueError("base images must be locked first (lock-images/build)")
        script_s3_creds = (
            "import os,stat\n"
            f"p='{self.secrets_dir}'\n"
            "for name in ('s3-access-key','s3-secret','sso-client-secret'):\n"
            "    info=os.lstat(os.path.join(p,name))\n"
            "    if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode)!=0o400:\n"
            "        raise SystemExit(f'{name} must be a 0400 regular file owned by UID10001')\n"
            "print('s3 credentials verified')\n")
        run(["docker", "run", "--rm", "--network", "none", "--read-only", "--user", "0:0",
             "--cap-drop", "ALL", "--cap-add", "DAC_OVERRIDE",
             "--security-opt", "no-new-privileges:true",
             "--mount", f"type=bind,src={self.secrets},dst={self.secrets_dir},ro",
             python_image, "python", "-c", script_s3_creds])
        lock = self.lock(core=True)
        if "S3_IMAGE" not in lock:
            raise ValueError("run lock-s3 first so the S3 server image is pinned")
        prefix = self.change_compose_prefix(compose_override)
        snapshot = self.state / "changes" / ("s3-" + uuid.uuid4().hex)
        snapshot.mkdir(parents=True, mode=0o700)
        shutil.copytree(self.config, snapshot / "config")
        script_buckets = (
            "import os,boto3\n"
            "s3=boto3.client('s3',endpoint_url=os.environ['SFSS_S3_ENDPOINT_URL'],"
            "region_name=os.environ.get('SFSS_S3_REGION','us-east-1'),"
            "aws_access_key_id=open(os.environ['SFSS_S3_ACCESS_KEY_FILE']).read().strip(),"
            "aws_secret_access_key=open(os.environ['SFSS_S3_SECRET_FILE']).read().strip())\n"
            "prefix=os.environ.get('SFSS_S3_BUCKET_PREFIX','sfss')\n"
            "for c in ('inbound-isolation','inbound-released','outbound-isolation','outbound-released','archive'):\n"
            "    try: s3.create_bucket(Bucket=prefix+'-'+c)\n"
            "    except s3.exceptions.BucketAlreadyOwnedByYou: pass\n"
            "print('functional buckets ready')\n")
        try:
            run([*prefix, "stop", "core"])
            run(["docker", "run", "--rm", "--network", "none", "--read-only", "--user", "0:0", "--cap-drop", "ALL",
                 "--cap-add", "CHOWN", "--cap-add", "FOWNER", "--cap-add", "DAC_OVERRIDE",
                 "--security-opt", "no-new-privileges:true",
                 "--mount", f"type=bind,src={self.state / 's3-data'},dst=/data",
                 lock["PYTHON_IMAGE"], "sh", "-c",
                 "chown 10001:10001 /data && chmod 0700 /data"])
            # 预检与建桶都需要对象存储可达；切换前它通常还没启动。
            run([*prefix, "up", "-d", "--pull", "never", "--no-build", "--wait", "--wait-timeout", "180", "minio"])
            # 把 answers 中新增的 SFSS_S3_* / SFSS_SSO_* 重新渲染进 core.env（fingerprint 只重封既有值）
            self.render(lock)
            fingerprint = self.fingerprint()
            # 失败重试：每次重试前确保 clamav 运行且病毒库装载完成（PING 3 连）
            preflight = {}
            for attempt in range(3):
                self._wait_clamav_responsive(prefix, lock)
                try:
                    preflight = self._preflight_keep_scanner_warm(lock)
                except ValueError as exc:
                    preflight = {"failed_checks": [str(exc)[:200]]}
                if preflight.get("status") == "ok" and preflight.get("production_candidate"):
                    break
                print(f"[enable-s3] 预检第 {attempt+1}/3 次未通过：{preflight.get('failed_checks')}", flush=True)
            else:
                raise ValueError("production preflight did not approve this configuration "
                                 f"after 3 attempts: {preflight.get('failed_checks')}")
            self.compose("run", "--rm", "--no-deps", "--entrypoint", "python", "core", "-c", script_buckets)
            run([*prefix, "up", "-d", "--pull", "never", "--no-build", "--no-deps", "--force-recreate",
                 "--wait", "--wait-timeout", "360", "core"])
            run([*prefix, "up", "-d", "--pull", "never", "--no-build", "--wait", "--wait-timeout", "360",
                 "blue", "green", "red", "admin"])
        except (OSError, ValueError, subprocess.CalledProcessError) as exc:
            try:
                run([*prefix, "stop", "core"])
            except (OSError, subprocess.CalledProcessError) as stop_error:
                raise ValueError(f"S3 enablement failed; core stop also failed: {stop_error}; "
                                 f"check service state manually; configuration snapshot: {snapshot}; cause: {exc}") from exc
            raise ValueError(f"S3 enablement failed; core remains stopped; configuration snapshot: {snapshot}; "
                             f"cause: {exc}") from exc
        return {"status":"ok", "operation":"enable-s3", "endpoint":endpoint,
                "fingerprint":fingerprint, "preflight":preflight,
                "configuration_snapshot":str(snapshot),
                "persistent_data_preserved":True, "existing_local_payloads_not_migrated":True}

    def create_s3_buckets(self, lock):
        """Start the pinned S3 server and create the functional buckets (idempotent)."""
        if "S3_IMAGE" not in lock:
            raise ValueError("run lock-s3 first so the S3 server image is pinned")
        self.compose("up", "-d", "--pull", "never", "--no-build", "--wait", "--wait-timeout", "180", "minio")
        run(["docker", "run", "--rm", "--network", "none", "--read-only", "--user", "0:0", "--cap-drop", "ALL",
             "--cap-add", "CHOWN", "--cap-add", "FOWNER", "--cap-add", "DAC_OVERRIDE",
             "--security-opt", "no-new-privileges:true",
             "--mount", f"type=bind,src={self.state / 's3-data'},dst=/data",
             lock["PYTHON_IMAGE"], "sh", "-c",
             "chown 10001:10001 /data && chmod 0700 /data"])
        script_buckets = (
            "import os,boto3\n"
            "s3=boto3.client('s3',endpoint_url=os.environ['SFSS_S3_ENDPOINT_URL'],"
            "region_name=os.environ.get('SFSS_S3_REGION','us-east-1'),"
            "aws_access_key_id=open(os.environ['SFSS_S3_ACCESS_KEY_FILE']).read().strip(),"
            "aws_secret_access_key=open(os.environ['SFSS_S3_SECRET_FILE']).read().strip())\n"
            "prefix=os.environ.get('SFSS_S3_BUCKET_PREFIX','sfss')\n"
            "for c in ('inbound-isolation','inbound-released','outbound-isolation','outbound-released','archive'):\n"
            "    try: s3.create_bucket(Bucket=prefix+'-'+c)\n"
            "    except s3.exceptions.BucketAlreadyOwnedByYou: pass\n"
            "print('functional buckets ready')\n")
        self.compose("run", "--rm", "--no-deps", "--entrypoint", "python", "core", "-c", script_buckets)

    def fingerprint(self):
        self.lock(core=True)
        self.offline()
        self.apply_pending_scanner_policy()
        result = self.admin("config-fingerprint")
        values = parse_env(self.config / "core.env")
        values["SFSS_EXPECTED_CONFIG_SHA256"] = result["sha256"]
        self.write_core(values)
        self.seal_configuration()
        return result

    def configuration_inventory(self):
        paths = [self.config / name for name in ("core.env", "production.yar", "blue.conf", "green.conf", "red.conf", "admin.conf",
                 *(f"{self.proxy_prefix}-{role}-proxy.inc" for role in ("green", "red", "admin")), "clamd.conf", "updater-freshclam.conf",
                 "core-ca-bundle.pem")]
        if self.landing_enabled():
            paths.append(self.config / "landing.conf")
        # 区域网关的入口脚本（nginx + 心跳循环）：存在时计入封存，被改动或删除都会在预检时暴露。
        if (self.config / "gateway-entrypoint.sh").exists():
            paths.append(self.config / "gateway-entrypoint.sh")
        inventory = {path.name:sha(regular(path)) for path in paths}
        inventory["compose.yaml"] = sha(HERE / "compose.yaml")
        script = """import hashlib,json,stat
from pathlib import Path
result={}
for path in sorted(Path('/tls').rglob('*')):
 info=path.lstat()
 if stat.S_ISDIR(info.st_mode): continue
 if not stat.S_ISREG(info.st_mode) or info.st_uid!=10001 or info.st_gid!=10001:
  raise SystemExit('TLS file ownership or type drifted')
 expected=0o400 if 'key' in path.name else 0o444
 if stat.S_IMODE(info.st_mode)!=expected: raise SystemExit('TLS file mode drifted')
 result[str(path.relative_to('/tls'))]=hashlib.sha256(path.read_bytes()).hexdigest()
print(json.dumps(result,sort_keys=True))
"""
        lock = json.loads(self.lock_path.read_text())
        tls = run(["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--user", "10001:10001",
                   "--security-opt", "no-new-privileges:true", "--mount", f"type=bind,src={self.state / 'tls'},dst=/tls,readonly",
                   lock["PYTHON_IMAGE"], "python", "-c", script], capture=True)
        inventory.update({"tls/" + key:value for key,value in json.loads(tls).items()})
        # smtp-password 是企业邮件系统的口令，由管理员经 stack.sh smtp-password 设置：不计入封存——
        # 换口令不必重新封存，封存记录里也不留一个可被离线猜解的口令哈希；上面的属主、类型与权限检查照样适用。
        script = """import hashlib,json,stat
from pathlib import Path
result={}
for path in sorted(Path('/secrets').iterdir()):
 info=path.lstat()
 if not stat.S_ISREG(info.st_mode) or info.st_uid!=10001 or info.st_gid!=10001 or stat.S_IMODE(info.st_mode) not in (0o400,0o600):
  raise SystemExit('secret file ownership, type or mode drifted')
 if path.name=='smtp-password': continue
 result[path.name]=hashlib.sha256(path.read_bytes()).hexdigest()
print(json.dumps(result,sort_keys=True))
"""
        secrets = run(["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--user", "10001:10001",
                       "--security-opt", "no-new-privileges:true", "--mount", f"type=bind,src={self.secrets},dst=/secrets,readonly",
                       lock["PYTHON_IMAGE"], "python", "-c", script], capture=True)
        inventory.update({"secrets/" + key:value for key,value in json.loads(secrets).items()})
        return inventory

    def seal_configuration(self):
        (self.config / "deployment.lock.json").write_text(json.dumps(self.configuration_inventory(), sort_keys=True, indent=2) + "\n")
        os.chmod(self.config / "deployment.lock.json", 0o600)

    def validate_configuration_seal(self):
        regular(self.config / "deployment.lock.json")
        if json.loads((self.config / "deployment.lock.json").read_text()) != self.configuration_inventory():
            raise ValueError("deployment configuration or TLS artifacts changed; review offline and explicitly fingerprint again")

    def refresh_signatures(self):
        lock = self.lock(core=True)
        self.offline()
        self.compose("stop", "clamav", "updater")
        source = ("DatabaseDirectory /var/lib/clamav\nDatabaseMirror " + self.values.get("CLAMAV_DATABASE_MIRROR", "database.clamav.net") +
                  "\nDNSDatabaseInfo current.cvd.clamav.net\nChecks 12\nScriptedUpdates yes\nTestDatabases yes\n")
        mirror = self.values.get("CLAMAV_DATABASE_MIRROR", "database.clamav.net")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]+", mirror):
            raise ValueError("ClamAV signature mirror must be a DNS hostname")
        freshclam = self.config / "freshclam.conf"
        temporary = self.config / (".freshclam-" + uuid.uuid4().hex)
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o444)
        with os.fdopen(descriptor, "w") as stream:
            stream.write(source)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, freshclam)
        run(["docker", "run", "--rm", "--read-only", "--user", "10001:10001", "--cap-drop", "ALL",
             "--security-opt", "no-new-privileges:true", "--pids-limit", "128", "--memory", "1g", "--cpus", "1",
             "--tmpfs", "/tmp:rw,noexec,nosuid,size=128m,uid=10001,gid=10001,mode=0700",
             "--mount", f"type=bind,src={self.state / 'clamdb'},dst=/var/lib/clamav",
             "--mount", f"type=bind,src={freshclam},dst=/etc/clamav/freshclam.conf,readonly",
             "--entrypoint", "sh", lock["CLAMAV_IMAGE"], "-ec", "umask 077; exec freshclam --stdout --config-file=/etc/clamav/freshclam.conf"])
        return {"status":"ok", "operation":"refresh-signatures", "mirror":mirror, "database":str(self.state / "clamdb")}

    def check_nginx(self, role, lock):
        if role not in ("blue", "green", "red", "admin", "landing"):
            raise ValueError("unknown nginx role")
        arguments = ["docker", "run", "--rm", "--network", "none", "--read-only", "--user", "10001:10001",
                     "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                     "--tmpfs", "/tmp:rw,noexec,nosuid,size=128m,uid=10001,gid=10001,mode=0700",
                     "--mount", f"type=bind,src={self.config / (role + '.conf')},dst=/etc/nginx/nginx.conf,readonly",
                     "--mount", f"type=bind,src={self.state / 'tls' / role},dst=/etc/sfss/tls,readonly"]
        if role == "blue":
            arguments += ["--mount", f"type=bind,src={self.state / 'socket'},dst={self.run_dir},readonly"]
        elif role != "landing":

            filename = f"{self.proxy_prefix}-{role}-proxy.inc"
            arguments += ["--mount", f"type=bind,src={self.config / filename},dst=/etc/nginx/{filename},readonly"]
        run([*arguments, "--entrypoint", "nginx", lock["NGINX_IMAGE"], "-t"])

    def preflight(self):
        lock = self.lock(core=True)
        self.offline()
        self.validate_configuration_seal()
        for role in ("blue", "green", "red", "admin") + (("landing",) if self.landing_enabled() else ()):
            self.check_nginx(role, lock)
        # 数据校验会读取对象存储中的既有载荷：S3 部署必须先让 minio 就绪，否则任何一次
        # down 之后的 up / renew / pki rotate 都会因对象存储不可达而预检失败。
        s3 = "S3_IMAGE" in lock
        try:
            self.compose("up", "-d", "--force-recreate", "--pull", "never", "--wait", "--wait-timeout", "360", "clamav")
            if s3:
                self.compose("up", "-d", "--pull", "never", "--no-build", "--wait", "--wait-timeout", "180", "minio")
            result = self.admin("preflight")
        finally:
            self.compose("stop", "clamav")
        return result

    def prepare_new_directory(self, path):
        path = Path(path)
        if path.exists() or path.resolve() != path:
            raise ValueError("operation directory must be new, absolute and free of symlinks")
        path.mkdir(parents=True, mode=0o700)
        run(["docker", "run", "--rm", "--network", "none", "--read-only", "--user", "0:0",
             "--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "FOWNER", "--cap-add", "DAC_OVERRIDE",
             "--mount", f"type=bind,src={path},dst=/operation", self.lock()["PYTHON_IMAGE"],
             "python", "-c", "import os; os.chown('/operation',10001,10001); os.chmod('/operation',0o700)"])

    def export(self, command, output):
        self.offline()
        self.validate_state()
        if not output or not Path(output).is_absolute():
            raise ValueError("an absolute --output destination is required")
        destination = Path(output)
        if destination.resolve() != destination or not outside(destination, self.state) or not outside(destination, self.secrets) or destination.exists():
            raise ValueError("output must be new, outside state/secrets, and free of symlinks")
        destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        scratch = self.state / "exports" / uuid.uuid4().hex
        self.prepare_new_directory(scratch)
        # 备份前的数据校验会读取对象存储中的载荷：S3 部署必须让 minio 可达。
        s3 = command == "backup" and "S3_IMAGE" in self.lock(core=True)
        try:
            if s3:
                self.compose("up", "-d", "--pull", "never", "--no-build", "--wait", "--wait-timeout", "180", "minio")
            result = json.loads(run(["docker", "compose", "--env-file", self.compose_env, "-f", HERE / "compose.yaml", "run", "--rm", "--no-deps",
                                     "--volume", f"{scratch}:/export", "--entrypoint", "sfss-admin", "core", command,
                                     "--data-dir", self.data_dir, "--output", "/export/artifact"], capture=True))
        finally:
            if s3:
                self.compose("stop", "minio")
        descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            subprocess.run(["docker", "run", "--rm", "--network", "none", "--read-only", "--user", "10001:10001",
                            "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--mount", f"type=bind,src={scratch},dst=/export,readonly",
                            self.lock()["PYTHON_IMAGE"], "python", "-c", "import shutil,sys; shutil.copyfileobj(open('/export/artifact','rb'),sys.stdout.buffer)"],
                           stdout=stream, check=True, env=docker_environment())
            stream.flush()
            os.fsync(stream.fileno())
        if result.get("sha256") and sha(destination) != result["sha256"]:
            raise ValueError("export copy SHA-256 differs from the application evidence")
        return {**result, "output":str(destination), "retained_job_artifact":str(scratch / "artifact")}

    def restore(self, archive, expected_sha256, output):
        lock = self.lock(core=True)
        self.offline()
        self.validate_state()
        if not archive or not Path(archive).is_absolute() or not output or not Path(output).is_absolute():
            raise ValueError("restore requires absolute --archive and --output paths")
        source, destination = regular(archive), Path(output)
        if source.resolve() != source or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256 or ""):
            raise ValueError("restore requires a non-link archive and a trusted64hex --expected-sha256")
        if not outside(destination, self.state) or not outside(destination, self.secrets):
            raise ValueError("restore drill output must be separate from source state and secrets")
        if sha(source) != expected_sha256:
            raise ValueError("backup SHA-256 does not match the trusted expected value")
        # Copy into a new UID10001 private job directory, never alter archive input.
        # 暂存目录只有 root 能进、归档一创建就是 0400：此前目录 0755、归档先按进程掩码写成 0644 再 chmod，整份
        # 数据库（含还没用过的决定令牌）在复制期间全局可读，演练完也没有人删这个目录（2026-12 的安全审计）。
        scratch = self.state / "restore-inputs" / uuid.uuid4().hex
        scratch.mkdir(parents=True, mode=0o700)
        staged = scratch / "archive.tar"
        copy_key(source, staged, 0o400)
        run(["docker", "run", "--rm", "--network", "none", "--read-only", "--user", "0:0", "--cap-drop", "ALL",
             "--cap-add", "CHOWN", "--mount", f"type=bind,src={staged},dst=/archive", lock["PYTHON_IMAGE"],
             "python", "-c", "import os; os.chown('/archive',10001,10001)"])
        try:
            self.prepare_new_directory(destination)
            args = ["docker", "run", "--rm", "--network", "none", "--read-only", "--user", "10001:10001", "--cap-drop", "ALL",
                    "--security-opt", "no-new-privileges:true", "--tmpfs", "/tmp:rw,noexec,nosuid,size=128m,uid=10001,gid=10001,mode=0700",
                    "--mount", f"type=bind,src={staged},dst=/archive.tar,readonly", "--mount", f"type=bind,src={destination},dst=/srv",
                    "--entrypoint", "sfss-admin", lock["CORE_IMAGE"]]
            result = json.loads(run([*args, "restore", "--archive", "/archive.tar", "--target", self.data_dir,
                                     "--expected-sha256", expected_sha256], capture=True))
            if "S3_IMAGE" in lock:
                # S3 部署的备份只含数据库与本地状态；载荷仍在对象存储里。恢复演练必须在能访问
                # 该对象存储的部署网络上校验，否则会把“存储不可达”误判成备份损坏。
                self.compose("up", "-d", "--pull", "never", "--no-build", "--wait", "--wait-timeout", "180", "minio")
                try:
                    verification = json.loads(self.compose(
                        "run", "--rm", "--no-deps", "--volume", f"{destination}:/restore:ro", "--entrypoint", "sfss-admin",
                        "core", "verify", "--data-dir", "/restore/" + Path(self.data_dir).name, capture=True))
                finally:
                    self.compose("stop", "minio")
            else:
                verification = json.loads(run([*args, "verify", "--data-dir", self.data_dir], capture=True))
            # 恢复的目标是容器里的数据目录（/srv/sfss-<方向>，双向是不带后缀的 /srv/sfss）；destination 挂在容器的 /srv，
            # 所以数据树在主机上是 destination 下以数据目录的名字命名的目录，校验时把同一个目录挂在 /restore 下再读一遍。
            return {**result, "output":str(destination / Path(self.data_dir).name), "verification":verification,
                    "source_data_preserved":True, "source_archive_sha256":sha(source)}
        finally:
            shutil.rmtree(scratch, ignore_errors=True)       # 演练用完就删，不把一份完整的数据库留在目录里

    def operate(self, command, output=None, offline_images=False, compose_override=None):
        if compose_override and command not in ("apply-clamav", "enable-s3"):
            raise ValueError("--compose-override is available only with apply-clamav or update-domain")
        if command == "apply-clamav": return self.apply_clamav(compose_override)
        if command == "enable-s3": return self.enable_s3(compose_override)
        if command == "lock-images": return self.lock_images(offline=offline_images)
        if command == "lock-s3":
            return self.lock_image(offline=offline_images, prefix="S3")
        if command == "prepare": return self.prepare()
        if command == "build": return self.build()
        self.lock(core=True)
        if command == "initialize":
            self.offline()
            result = self.admin("initialize", "--data-dir", self.data_dir)
            if self.values.get("SFSS_STORAGE_BACKEND") == "s3":
                self.create_s3_buckets(self.lock(core=True))
            # 全新部署：把应答文件里的来源网段记入数据库，再封存指纹（这条记录计入配置指纹）。
            result["access_policy"] = self.seed_access_policy()
            return {**result, "fingerprint":self.fingerprint()}
        if command == "fingerprint": return self.fingerprint()
        if command == "refresh-signatures": return self.refresh_signatures()
        if command == "preflight": return self.preflight()
        if command == "up":
            result = self.preflight()
            if result.get("status") != "ok" or not result.get("production_candidate"):
                raise ValueError("production preflight did not approve this configuration")
            self.compose("up", "-d", "--pull", "never", "--no-build")
            return {"status":"ok", "operation":"up", "preflight":result}
        if command == "down":
            self.compose("down")
            return {"status":"ok", "operation":"down", "persistent_data_preserved":True}
        if command == "status":
            listing = self.compose("ps", "--all", "--format", "json", capture=True)
            containers = ([] if not listing else json.loads(listing) if listing.startswith("[") else
                          [json.loads(line) for line in listing.splitlines()])
            return {"status":"ok", "containers":containers}
        if command in ("backup", "export-audit"):
            return self.export(command, output)
        if command == "restore":
            raise ValueError("restore requires --archive and --expected-sha256")
        raise ValueError(f"unknown command: {command}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env", required=True, help="literal deployment answers file")
    parser.add_argument("command", choices=("lock-images", "import-image-lock", "lock-s3", "prepare", "build", "export-release", "revoke-local-password", "smtp-password", "initialize", "fingerprint", "refresh-signatures", "preflight", "up", "down", "status", "backup", "export-audit", "restore", "apply-clamav", "enable-s3", "update-domain", "show-access-policy", "set-access-policy", "upgrade-release", "rollback-release"))
    parser.add_argument("--image-lock")
    parser.add_argument("--username", help="account whose local password is removed (revoke-local-password)")
    parser.add_argument("--management-cidrs", help="networks allowed to reach the management console (set-access-policy)")
    parser.add_argument("--landing-green-cidrs", help="source networks the landing entry sends to the green portal (set-access-policy)")
    parser.add_argument("--landing-red-cidrs", help="source networks the landing entry sends to the red portal (set-access-policy)")
    parser.add_argument("--green-portal-cidrs", help="networks allowed to open the green portal itself; empty means no restriction (set-access-policy)")
    parser.add_argument("--red-portal-cidrs", help="networks allowed to open the red portal itself; empty means no restriction (set-access-policy)")
    parser.add_argument("--backup-output", help="new absolute path of the data backup taken before upgrade-release (default: /var/backups/sfss-<direction>/)")
    parser.add_argument("--snapshot", help="snapshot directory reported by upgrade-release (rollback-release)")
    parser.add_argument("--compose-override", help="explicit extra Compose file for configuration changes (e.g. isolated QA networks)")
    parser.add_argument("--zone", choices=("admin", "green", "red"))
    parser.add_argument("--domain", help="new gateway DNS hostname")
    parser.add_argument("--certificate", help="new PEM server certificate chain")
    parser.add_argument("--private-key", help="matching unencrypted PEM private key")
    parser.add_argument("--output", help="new absolute path of the export file (backup/export-audit) or of the release directory (export-release)")
    parser.add_argument("--archive")
    parser.add_argument("--expected-sha256")
    parser.add_argument("--offline-images", action="store_true", help="lock existing reviewed registry-digest images without pulling (lock-images only)")
    args = parser.parse_args(argv)
    try:
        if args.offline_images and args.command not in ("lock-images", "lock-s3"):
            raise ValueError("--offline-images is available only with lock-images/lock-s3")
        if args.compose_override and args.command not in ("apply-clamav", "enable-s3", "update-domain"):
            raise ValueError("--compose-override is available only with apply-clamav, enable-s3 or update-domain")
        if args.command != "update-domain" and any((args.zone, args.domain, args.certificate, args.private_key)):
            raise ValueError("domain options are available only with update-domain")
        if args.command != "set-access-policy" and any((args.management_cidrs, args.landing_green_cidrs, args.landing_red_cidrs,
                                                        args.green_portal_cidrs, args.red_portal_cidrs)):
            raise ValueError("access policy options are available only with set-access-policy")
        if args.command != "upgrade-release" and args.backup_output:
            raise ValueError("--backup-output is available only with upgrade-release")
        if args.command != "rollback-release" and args.snapshot:
            raise ValueError("--snapshot is available only with rollback-release")
        if args.command == "upgrade-release" and not (args.image_lock and args.expected_sha256):
            raise ValueError("upgrade-release requires --image-lock and --expected-sha256")
        if args.command == "rollback-release" and not args.snapshot:
            raise ValueError("rollback-release requires --snapshot")
        deployment = Deployment(args.env)
        deployment.state.mkdir(parents=True, exist_ok=True, mode=0o755)
        lock_path = deployment.state / ".operation.lock"
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "r+") as guard:
            fcntl.flock(guard.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            if args.command == "import-image-lock":
                if not args.image_lock or not args.expected_sha256:
                    raise ValueError("import-image-lock requires --image-lock and --expected-sha256")
                result = deployment.import_image_lock(args.image_lock, args.expected_sha256)
            elif args.command == "export-release":
                if not args.output:
                    raise ValueError("export-release requires --output <new absolute directory>")
                result = deployment.export_release(args.output)
            elif args.command == "revoke-local-password":
                if not args.username:
                    raise ValueError("revoke-local-password requires --username")
                result = deployment.revoke_local_password(args.username)
            elif args.command == "smtp-password":
                result = deployment.smtp_password()
            elif args.command == "show-access-policy":
                result = deployment.show_access_policy()
            elif args.command == "set-access-policy":
                result = deployment.set_access_policy(args.management_cidrs, args.landing_green_cidrs, args.landing_red_cidrs,
                                                      args.green_portal_cidrs, args.red_portal_cidrs)
            elif args.command == "upgrade-release":
                result = deployment.upgrade_release(args.image_lock, args.expected_sha256, args.backup_output)
            elif args.command == "rollback-release":
                result = deployment.rollback_release(args.snapshot)
            elif args.command == "update-domain":
                result = deployment.update_domain(args.zone, args.domain, args.certificate, args.private_key, args.compose_override)
            else:
                result = (deployment.restore(args.archive, args.expected_sha256, args.output) if args.command == "restore" else
                          deployment.operate(args.command, args.output, args.offline_images, args.compose_override))
            emit(result)
    except (OSError, ValueError, subprocess.CalledProcessError, json.JSONDecodeError) as exc:
        emit({"status":"error", "operation":args.command, "detail":str(exc)})
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

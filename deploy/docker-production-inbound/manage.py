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


LANDING_TEMPLATE = REPO / "deploy" / "nginx" / "landing-inbound.conf"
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
    project = values.get("COMPOSE_PROJECT_NAME", "sfss-inbound-production")
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", project):
        raise ValueError("invalid compose project name")
    values["COMPOSE_PROJECT_NAME"] = project
    for key in ("GREEN_PORT", "RED_PORT", "ADMIN_PORT"):
        port = int(values.get(key, {"GREEN_PORT":8443, "RED_PORT":8444, "ADMIN_PORT":8445}[key]))
        if not 1024 <= port <= 65535:
            raise ValueError("gateway ports must be between1024 and65535")
        values[key] = str(port)
    if len({values[key] for key in ("GREEN_PORT", "RED_PORT", "ADMIN_PORT")}) != 3:
        raise ValueError("gateway host ports must be distinct")
    if values.get("LANDING_DOMAIN", "").strip():
        try:
            port = int(values.get("LANDING_PORT", "8443"))
        except (TypeError, ValueError) as exc:
            raise ValueError("LANDING_PORT must be an integer") from exc
        if not 1024 <= port <= 65535:
            raise ValueError("landing port must be between 1024 and 65535")
        values["LANDING_PORT"] = str(port)
        if values["LANDING_PORT"] in {values[key] for key in ("GREEN_PORT", "RED_PORT", "ADMIN_PORT")}:
            raise ValueError("landing host port must be distinct from the gateway ports")
    ipaddress.ip_address(values.get("BIND_ADDRESS", "127.0.0.1"))
    for key in ("GATEWAY_SUBNET", "SCANNER_SUBNET", "IDENTITY_SUBNET"):
        default = {"GATEWAY_SUBNET":"172.29.10.0/24", "SCANNER_SUBNET":"172.29.11.0/24",
                   "IDENTITY_SUBNET":"172.29.12.0/24"}[key]
        network = ipaddress.ip_network(values.get(key, default))
        if network.version != 4 or network.num_addresses < 16:
            raise ValueError("deployment networks require IPv4 subnets with at least 16 addresses")
        values[key] = str(network)
    for key, network_key in (("BLUE_ADDRESS", "GATEWAY_SUBNET"), ("CLAMAV_ADDRESS", "SCANNER_SUBNET")):
        expected = str(ipaddress.ip_network(values[network_key]).network_address + 10)
        if key in values and values[key] != expected:
            raise ValueError(f"{key} is derived from the reviewed subnet")
        values[key] = expected
    return state, secrets


class Deployment:
    def __init__(self, answers):
        self.values = parse_env(answers)
        self.state, self.secrets = configuration(self.values)
        self.config = self.state / "config"
        self.lock_path = self.config / "images.lock.json"
        self.compose_env = self.config / "compose.env"

    def landing_enabled(self):
        return bool(self.values.get("LANDING_DOMAIN", "").strip())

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
        if "SSO_IMAGE" in lock: names += ["SSO_IMAGE"]
        for name in tuple(names):
            if not PIN.fullmatch(lock.get(name, "")):
                raise ValueError(f"unlocked image: {name}; run lock-images/build explicitly")
            observed = run(["docker", "image", "inspect", lock[name], "--format", "{{.Id}}"], capture=True)
            if lock.get(name + "_ID") != observed:
                raise ValueError(f"local image identity changed: {name}")
        expected = {**self.values, **{key:value for key,value in lock.items() if key.endswith("_IMAGE")}}
        expected = {key:value for key,value in expected.items() if not key.startswith("SFSS_")}
        profiles = []
        if "S3_IMAGE" in lock: profiles.append("s3")
        if self.values.get("SFSS_AUTH_BACKEND") == "oidc": profiles.append("sso")
        if self.landing_enabled(): profiles.append("landing")
        if profiles: expected["COMPOSE_PROFILES"] = ",".join(profiles)
        if parse_env(self.compose_env) != expected:
            raise ValueError("compose.env differs from the reviewed answers and immutable image lock")
        if core:
            effective = json.loads(self.compose("config", "--format", "json", capture=True))
            for name, service in effective["services"].items():
                expected_image = (lock["UPDATER_IMAGE"] if name == "updater" else lock["CORE_IMAGE"] if name == "core"
                                  else lock["CLAMAV_IMAGE"] if name == "clamav" else lock["S3_IMAGE"] if name == "minio"
                                  else lock["SSO_IMAGE"] if name == "keycloak"
                                  else lock["NGINX_IMAGE"])
                if service.get("image") != expected_image:
                    raise ValueError(f"effective service image differs from image lock: {name}")
                if service.get("privileged") or service.get("cap_add") or service.get("devices") or service.get("pid") == "host" or service.get("ipc") == "host":
                    raise ValueError(f"effective service adds unreviewed host privileges: {name}")
                if name == "keycloak":
                    # Keycloak 需要写自身运行时目录并绑定低端口，采用 root + 只读根 +
                    # drop ALL + no-new-privileges 的等价沙箱（数据/凭据均为只读挂载）。
                    if service.get("user") not in (None, "0", "0:0", "root"):
                        raise ValueError(f"keycloak sandbox user drifted: {name}")
                    # Keycloak 的 Quarkus 构建需要写自身运行目录，不能 read_only；
                    # 其数据在独立命名卷、凭据只读挂载，仍要求 drop ALL。
                    if service.get("cap_drop") != ["ALL"]:
                        raise ValueError(f"keycloak sandbox differs from reviewed baseline: {name}")
                elif service.get("user") != "10001:10001" or not service.get("read_only") or service.get("cap_drop") != ["ALL"]:
                    raise ValueError(f"effective service sandbox differs from reviewed baseline: {name}")
                for volume in service.get("volumes", []):
                    if volume.get("type") != "bind":
                        raise ValueError("only reviewed host bind paths are allowed")
                    path = Path(volume["source"])
                    if not (path == self.secrets or path == self.state or self.state in path.parents):
                        raise ValueError("effective volume is outside the deployment's reviewed paths")
            expected_mounts = {
                "core": {(str(self.state / "data"), "/srv/sfss-inbound", False),
                         (str(self.state / "socket"), "/run/sfss-inbound", False),
                         (str(self.state / "updater-socket"), "/run/sfss-updater", True),
                         (str(self.config / "clamd.conf"), "/etc/sfss/clamd.conf", True),
                         (str(self.secrets), "/run/credentials/sfss-inbound", True),
                         (str(self.config / "production.yar"), "/etc/sfss/rules/production.yar", True)},
                "blue": {(str(self.config / "blue.conf"), "/etc/nginx/nginx.conf", True),
                         (str(self.state / "tls/blue"), "/etc/sfss/tls", True),
                         (str(self.state / "socket"), "/run/sfss-inbound", True)},
                "updater": {(str(self.config / "updater-freshclam.conf"), "/etc/sfss/freshclam.conf", True),
                            (str(self.state / "clamdb"), "/var/lib/clamav", False),
                            (str(self.state / "updater-socket"), "/run/sfss-updater", False)},
                "clamav": {(str(self.config / "clamd.conf"), "/etc/clamav/clamd.conf", True),
                           (str(self.state / "clamdb"), "/var/lib/clamav", True),
                           (str(self.state / "scanner-tmp"), "/tmp", False)},
                "minio": {(str(self.state / "s3-data"), "/data", False),
                          (str(self.secrets), "/run/credentials/sfss-inbound", True)},
                "keycloak": {(str(self.config / "keycloak-realm.json"), "/opt/keycloak/data/import/realm.json", True),
                             (str(self.state / "keycloak-data"), "/opt/keycloak/data", False)},
                "landing": {(str(self.config / "landing.conf"), "/etc/nginx/nginx.conf", True),
                            (str(self.state / "tls" / "landing"), "/etc/sfss/tls", True)},
                **{role: {(str(self.config / f"{role}.conf"), "/etc/nginx/nginx.conf", True),
                          (str(self.config / f"sfss-in-{role}-proxy.inc"), f"/etc/nginx/sfss-in-{role}-proxy.inc", True),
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
                if service.get("entrypoint") != ["nginx"] or service.get("command") != ["-g", "daemon off;"]:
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
            if "keycloak" in effective["services"]: expected_networks["keycloak"] = {"identity"}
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
            if "keycloak" in effective["services"] and not effective["services"]["keycloak"].get("ports"):
                raise ValueError("keycloak must publish loopback 8080 for browser SSO flow")
            for name in ("core", "blue", "clamav", "updater"):
                if effective["services"][name].get("ports"):
                    raise ValueError("core, blue ingress and scanner must have no host published ports")
        return lock

    def save_lock(self, lock):
        self.config.mkdir(parents=True, exist_ok=True, mode=0o755)
        self.lock_path.write_text(json.dumps(lock, sort_keys=True, indent=2) + "\n")
        self.write_compose_env(lock)

    def write_compose_env(self, lock):
        items = {**self.values, **{key:value for key,value in lock.items() if key.endswith("_IMAGE")}}
        profiles = []
        if "S3_IMAGE" in lock: profiles.append("s3")
        if self.values.get("SFSS_AUTH_BACKEND") == "oidc": profiles.append("sso")
        if self.landing_enabled(): profiles.append("landing")
        if profiles: items["COMPOSE_PROFILES"] = ",".join(profiles)
        # Compose reads this literal file; input parser rejects interpolation metacharacters.
        self.compose_env.write_text("".join(f"{key}={value}\n" for key,value in sorted(items.items())
                                           if not key.startswith("SFSS_")))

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
                  f"(Path('/srv/sfss-inbound'), require_database={not initialize!r})")
        self.compose("run", "--rm", "--no-deps", "--entrypoint", "python", "core", "-c", script)

    def admin(self, *args):
        self.validate_state(initialize=args[0] == "initialize")
        output = self.compose("run", "--rm", "--no-deps", "--entrypoint", "sfss-admin", "core", *args, capture=True)
        return json.loads(output)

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
        for prefix, key in (("S3", "S3_IMAGE_SOURCE"), ("SSO", "SSO_IMAGE_SOURCE")):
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
        """Pin an optional extra image (S3/SSO) on an existing deployment, keeping the rest of the lock."""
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

    def render(self, lock):
        required = ("SFSS_RELEASE_ID", "SFSS_BOOTSTRAP_ADMINS", "SFSS_ADMIN_SOURCE_CIDRS", "SFSS_YARA_RULES")
        for name in required:
            if not self.values.get(name) or re.search(r"CHANGE-ME|REPLACE_WITH", self.values[name]):
                raise ValueError(f"real deployment value is required: {name}")
        allowed_cidrs = [str(ipaddress.ip_network(value.strip())) for value in self.values["SFSS_ADMIN_SOURCE_CIDRS"].split(",")]
        if any(ipaddress.ip_network(value).prefixlen == 0 for value in allowed_cidrs):
            raise ValueError("management source allowlist must not include all IPv4 or IPv6 sources")
        source = parse_env(REPO / "deploy" / "sfss-inbound.env.example")
        backend = self.values.get("SFSS_AUTH_BACKEND", "")
        if backend != "oidc":
            # LDAP 认证已移除：生产登录统一经 Keycloak SSO
            raise ValueError("SFSS_AUTH_BACKEND must be oidc (Keycloak SSO); LDAP authentication was removed")
        fixed = {"SFSS_ENVIRONMENT":"production", "SFSS_DEPLOYMENT_MODE":"inbound",
                 "SFSS_AUTH_BACKEND":backend,
                 "SFSS_DEV_TOKENS_ENABLED":"false", "SFSS_LOCAL_CREDENTIALS":"", "SFSS_ALLOW_LOCAL_APPROVAL":"false",
                 "SFSS_ALLOW_BASIC_AUTH":"false", "SFSS_REQUIRE_TRUSTED_PROXY":"true", "SFSS_REQUIRE_FORWARDED_HTTPS":"true",
                 "SFSS_TRUSTED_ZONE_PROXY_CIDRS":"127.0.0.1/32,::1/128", "SFSS_SCANNERS":"clamav,yara",
                 "SFSS_CLAMAV_CONFIG_FILE":"/etc/sfss/clamd.conf",
                 "SFSS_DATA_DIR":"/srv/sfss-inbound", "SFSS_CLAMAV_HOST":self.values["CLAMAV_ADDRESS"],
                 "SFSS_MANIFEST_HMAC_KEY_FILE":"/run/credentials/sfss-inbound/manifest-hmac"}
        for key, value in fixed.items():
            if key in self.values and self.values[key] != value:
                raise ValueError(f"deployment invariant cannot be overridden: {key}")
        source.update({key:value for key,value in self.values.items() if key.startswith("SFSS_")})
        source.update(fixed)
        self.sso_redirect_uris(lock)
        if str(source.get("SFSS_SSO_ISSUER_URL", "")).startswith("http://") and \
                str(source.get("SFSS_SSO_ALLOW_INSECURE_ENDPOINT", "")).lower() not in {"1", "true", "yes"}:
            raise ValueError("a plaintext http:// Keycloak issuer requires SFSS_SSO_ALLOW_INSECURE_ENDPOINT=true "
                             "(isolated internal identity network only)")
        if source.get("SFSS_STORAGE_BACKEND") == "s3":
            for key in ("SFSS_S3_ENDPOINT_URL", "SFSS_S3_ACCESS_KEY_FILE", "SFSS_S3_SECRET_FILE"):
                if not source.get(key):
                    raise ValueError(f"S3 storage backend requires {key}")
        yara = regular(self.values["SFSS_YARA_RULES"])
        shutil.copyfile(yara, self.config / "production.yar")
        os.chmod(self.config / "production.yar", 0o444)
        source.update({"SFSS_EXPECTED_PYTHON_VERSION":lock["python"], "SFSS_EXPECTED_CONFIG_SHA256":"0"*64,
                       "SFSS_YARA_RULES":"/etc/sfss/rules/production.yar", "SFSS_YARA_RULES_SHA256":sha(yara),
                       "SFSS_ADMIN_SOURCE_CIDRS":",".join(allowed_cidrs)})
        # Raw secret values and approval-relay settings have no place in inbound deployment answers.
        for key in source:
            if key.startswith("SFSS_APPROVAL_RELAY_") or key == "SFSS_MANIFEST_HMAC_KEY":
                raise ValueError(f"unsupported inbound setting: {key}")
        self.write_core(source)
        header = NGINX_HTTP_HEADER
        for role in ("blue", "green", "red", "admin"):
            original = "blue-core-inbound.conf" if role == "blue" else f"{role}-inbound.conf"
            content = (REPO / "deploy" / "nginx" / original).read_text()
            content = content.replace("listen 443 ssl http2;", "listen 8443 ssl http2;")
            content = content.replace("/run/sfss-inbound/sfss.sock", "/run/sfss-inbound/core.sock")
            replacements = {f"{role}-fullchain.pem":"server.pem", f"{role}-key.pem":"server-key.pem",
                            "blue-fullchain.pem":"server.pem", "blue-key.pem":"server-key.pem",
                            "zone-gateway-ca.pem":"client-ca.pem", "zone-gateway-ca.crl.pem":"client-ca.crl.pem"}
            for before, after in replacements.items():
                content = content.replace(before, after)
            if role == "admin":
                content = content.replace("allow 10.20.10.0/24;", "\n".join(f"allow {cidr};" for cidr in allowed_cidrs))
            (self.config / f"{role}.conf").write_text(header + content + "\n}\n")
            if role != "blue":
                inc = (REPO / "deploy" / "nginx" / f"sfss-in-{role}-proxy.inc").read_text()
                inc = inc.replace("proxy_pass https://blue-in-sfss.internal:8443;",
                                  "proxy_pass https://" + self.values["BLUE_ADDRESS"] + ":8443;")
                inc = inc.replace(f"{role}-gateway-client.pem", "client.pem").replace(f"{role}-gateway-client-key.pem", "client-key.pem")
                (self.config / f"sfss-in-{role}-proxy.inc").write_text(inc)
        self.render_landing()
        clamd = (REPO / "deploy" / "clamav" / "clamd.conf.example").read_text()
        clamd = clamd.replace("User clamav", "# Already runs as UID10001").replace("TCPAddr 127.0.0.1", "TCPAddr 0.0.0.0")
        (self.config / "clamd.conf").write_text(clamd.replace("SelfCheck 600", "SelfCheck 30"))
        (self.config / "updater-freshclam.conf").write_text("DatabaseDirectory /var/lib/clamav\nDatabaseOwner sfss\nDatabaseMirror database.clamav.net\nDNSDatabaseInfo current.cvd.clamav.net\nScriptedUpdates yes\nTestDatabases yes\nConnectTimeout 20\nReceiveTimeout 120\n")
        for path in self.config.iterdir():
            if path.name != "core.env":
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
            for name in names:
                shutil.copyfile(regular(tls / role / name), destination / name)
        secrets_existed = self.secrets.exists()
        self.secrets.mkdir(parents=True, exist_ok=True, mode=0o700)
        script = '''import os,secrets,stat
from pathlib import Path
for name,mode in (("data",0o700),("socket",0o750),("clamdb",0o700),("scanner-tmp",0o700),("updater-socket",0o700),("s3-data",0o700)):
 p=Path("/state")/name; p.mkdir(mode=mode); os.chown(p,10001,10001)
for p in Path("/state/tls").rglob("*"):
 if p.is_file(): os.chown(p,10001,10001); p.chmod(0o400 if "key" in p.name else 0o444)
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
k=Path("/state")/"keycloak-data"
if not k.exists(): k.mkdir(mode=0o700); os.chown(k,1000,0)
'''
        script = script.replace("SECRETS_EXISTED", repr(secrets_existed))
        run(["docker", "run", "--rm", "--network", "none", "--read-only", "--user", "0:0", "--cap-drop", "ALL",
             "--cap-add", "CHOWN", "--cap-add", "FOWNER", "--cap-add", "DAC_OVERRIDE",
             "--security-opt", "no-new-privileges:true", "--mount", f"type=bind,src={self.state},dst=/state",
             "--mount", f"type=bind,src={self.secrets},dst=/secrets", lock["PYTHON_IMAGE"], "python", "-c", script])
        # Copy the reviewed image's bundled signatures once into the fresh persistent tree.
        run(["docker", "run", "--rm", "--network", "none", "--read-only", "--user", "0:0", "--cap-drop", "ALL",
             "--cap-add", "CHOWN", "--cap-add", "FOWNER", "--cap-add", "DAC_OVERRIDE", "--entrypoint", "sh",
             "--mount", f"type=bind,src={self.state / 'clamdb'},dst=/signatures", lock["CLAMAV_IMAGE"], "-ec",
             "cp /var/lib/clamav/*.cvd* /signatures/; chown 10001:10001 /signatures/*; chmod 0600 /signatures/*"])
        self.ensure_sso_bootstrap(lock)
        return {"status":"ok", "operation":"prepare", "state":str(self.state), "fresh":True, "auth_backend":"oidc"}

    def build(self):
        lock = self.lock()
        release = self.values.get("SFSS_RELEASE_ID", "")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", release) or "CHANGE-ME" in release:
            raise ValueError("valid release ID required before build")
        if (self.state / "data" / "sfss.db").exists():
            raise ValueError("build requires a fresh release state tree; existing deployment must retain its immutable image")
        tag = "sfss-inbound-production:" + release.lower()
        run(["docker", "build", "--build-arg", f"PYTHON_IMAGE={lock['PYTHON_IMAGE']}", "-t", tag,
             "-f", HERE / "Dockerfile.core", REPO])
        lock["CORE_IMAGE"] = run(["docker", "image", "inspect", tag, "--format", "{{.Id}}"], capture=True)
        lock["CORE_IMAGE_ID"] = lock["CORE_IMAGE"]
        updater_tag = "sfss-inbound-updater:" + release.lower()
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
        artifacts = [path for path in (REPO / "src").rglob("*") if path.is_file() and "__pycache__" not in path.parts]
        artifacts += [REPO / "requirements-production.txt", HERE / "Dockerfile.core", HERE / "core-entrypoint.py",
                      HERE / "Dockerfile.updater", HERE / "Dockerfile.updater.dockerignore"]
        lock["source_sha256"] = hashlib.sha256(b"".join(path.relative_to(REPO).as_posix().encode() + bytes.fromhex(sha(path))
            for path in sorted(artifacts))).hexdigest()
        self.save_lock(lock)
        return {"status":"ok", "operation":"build", "image":lock["CORE_IMAGE"], "updater_image":lock["UPDATER_IMAGE"], "python":lock["python"]}

    def apply_pending_scanner_policy(self):
        script = "import sqlite3,json; c=sqlite3.connect('file:/srv/sfss-inbound/sfss.db?mode=ro',uri=True); r=c.execute(\"SELECT value FROM system_config WHERE key='clamav_max_files'\").fetchone(); print(json.dumps({'max_files':int(r[0]) if r else None}))"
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

    def sso_redirect_uris(self, lock):
        """每个门户网关一条 https://<host>/v1/auth/sso/callback（逗号或空格分隔）；同时校验 issuer 与镜像锁定。"""
        uris = [u.strip() for u in self.values.get("SFSS_SSO_REDIRECT_URIS", "").replace(" ", ",").split(",") if u.strip()]
        parsed = [urlparse(uri) for uri in uris]
        if (not parsed or len(uris) != len(set(uris)) or
                any(url.scheme != "https" or not url.hostname or url.username is not None
                    or url.path != "/v1/auth/sso/callback" or url.params or url.query or url.fragment
                    or "*" in url.netloc or not 0 < (url.port or 443) < 65536 for url in parsed)):
            raise ValueError("SFSS_SSO_REDIRECT_URIS requires distinct exact HTTPS portal callback URLs")
        issuer = urlparse(self.values.get("SFSS_SSO_ISSUER_URL", ""))
        if (issuer.scheme not in {"http", "https"} or not issuer.hostname or issuer.username is not None
                or issuer.params or issuer.query or issuer.fragment or not issuer.path.rstrip("/").endswith("/realms/sfss")):
            raise ValueError("oidc auth requires SFSS_SSO_ISSUER_URL")
        if "SSO_IMAGE" not in lock:
            raise ValueError("set SSO_IMAGE_SOURCE in the answers and run lock-sso before enabling SSO login")
        return uris

    @staticmethod
    def sso_realm(client_secret, redirect_uris, client_id="sfss-web"):
        """供 Keycloak --import-realm 导入的 realm：一个机密客户端（授权码流程），不含用户。"""
        return {"realm": "sfss", "enabled": True, "sslRequired": "none",
                "clients": [{"clientId": client_id, "enabled": True, "protocol": "openid-connect",
                             "publicClient": False, "secret": client_secret, "redirectUris": redirect_uris,
                             "directAccessGrantsEnabled": False, "standardFlowEnabled": True,
                             "attributes": {"pkce.code.challenge.method": "S256"}}],
                "users": []}

    def ensure_sso_bootstrap(self, lock):
        """客户端密钥只生成一次并写入 secrets；realm JSON 挂载给 Keycloak 的 --import-realm。

        已存在的 realm 文件由运维管理；Keycloak 不会重新导入已有 realm。
        """
        realm_path = self.config / "keycloak-realm.json"
        if realm_path.exists() or realm_path.is_symlink():
            regular(realm_path)
            return False
        redirect_uris = self.sso_redirect_uris(lock)
        # The host operator cannot traverse the core-owned secrets directory.
        # Generate/reuse the secret inside the helper; never place it on the command line.
        script = '''import os,secrets,stat
from pathlib import Path
p=Path("/secrets/sso-client-secret")
try:
 fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
except FileExistsError:
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 with os.fdopen(fd) as stream:
  s=os.fstat(stream.fileno())
  if not stat.S_ISREG(s.st_mode) or (s.st_uid,s.st_gid)!=(10001,10001) or s.st_mode & 0o077:
   raise SystemExit("invalid OIDC secret file metadata")
  value=stream.read(4097).strip()
else:
 value=secrets.token_hex(32)
 with os.fdopen(fd,"w") as stream:
  stream.write(value+"\\n"); stream.flush(); os.fchown(stream.fileno(),10001,10001); os.fsync(stream.fileno())
print(value)
'''
        client_secret = run(["docker", "run", "--rm", "--network", "none", "--read-only", "--user", "0:0",
             "--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "FOWNER",
             "--cap-add", "DAC_OVERRIDE", "--security-opt", "no-new-privileges:true",
             "--mount", f"type=bind,src={self.secrets},dst=/secrets",
             lock["PYTHON_IMAGE"], "python", "-c", script], capture=True)
        if not 32 <= len(client_secret) <= 4096 or any(not 33 <= ord(c) <= 126 for c in client_secret):
            raise ValueError("invalid OIDC client secret file")
        # Keycloak runs as UID 1000. It sees a file bind mount, while the
        # host config directory prevents other local users reading the import.
        self.config.chmod(0o700)
        with realm_path.open("x") as stream:
            json.dump(self.sso_realm(client_secret, redirect_uris,
                                     self.values.get("SFSS_SSO_CLIENT_ID", "sfss-web")), stream, indent=2)
            stream.write("\n")
        realm_path.chmod(0o444)
        return True

    def enable_s3(self, compose_override=None):
        """Switch payload storage to the S3 backend with the full production gate.

        Prerequisites (reviewed answers): S3_IMAGE_SOURCE locked via lock-s3,
        SFSS_STORAGE_BACKEND=s3, SFSS_S3_ENDPOINT_URL, and credential file
        answers pointing inside the deployment secrets directory. Creates the
        four functional buckets, reseals the fingerprint, preflights, then
        recreates core. Existing local payloads are NOT migrated.
        """
        sso_mode = self.values.get("SFSS_AUTH_BACKEND") == "oidc"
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
        if sso_mode:
            self.sso_redirect_uris(pinned)
        python_image = pinned.get("PYTHON_IMAGE")
        if not python_image:
            raise ValueError("base images must be locked first (lock-images/build)")
        script_s3_creds = (
            "import os,stat\n"
            "p='/run/credentials/sfss-inbound'\n"
            "for name in ('s3-access-key','s3-secret','sso-client-secret'):\n"
            "    info=os.lstat(os.path.join(p,name))\n"
            "    if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode)!=0o400:\n"
            "        raise SystemExit(f'{name} must be a 0400 regular file owned by UID10001')\n"
            "print('s3 credentials verified')\n")
        run(["docker", "run", "--rm", "--network", "none", "--read-only", "--user", "0:0",
             "--cap-drop", "ALL", "--cap-add", "DAC_OVERRIDE",
             "--security-opt", "no-new-privileges:true",
             "--mount", f"type=bind,src={self.secrets},dst=/run/credentials/sfss-inbound,ro",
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
            # 把 answers 中新增的 SFSS_S3_* / SFSS_SSO_* 重新渲染进 core.env（fingerprint 只重封既有值）
            self.render(lock)
            if sso_mode:
                self.ensure_sso_bootstrap(lock)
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
            if sso_mode:
                run([*prefix, "up", "-d", "--pull", "never", "--no-build", "--wait", "--wait-timeout", "360", "keycloak"])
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
                 "sfss-in-green-proxy.inc", "sfss-in-red-proxy.inc", "sfss-in-admin-proxy.inc", "clamd.conf", "updater-freshclam.conf")]
        if self.landing_enabled():
            paths.append(self.config / "landing.conf")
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
        script = """import hashlib,json,stat
from pathlib import Path
result={}
for path in sorted(Path('/secrets').iterdir()):
 info=path.lstat()
 if not stat.S_ISREG(info.st_mode) or info.st_uid!=10001 or info.st_gid!=10001 or stat.S_IMODE(info.st_mode) not in (0o400,0o600):
  raise SystemExit('secret file ownership, type or mode drifted')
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
            arguments += ["--mount", f"type=bind,src={self.state / 'socket'},dst=/run/sfss-inbound,readonly"]
        elif role != "landing":

            filename = f"sfss-in-{role}-proxy.inc"
            arguments += ["--mount", f"type=bind,src={self.config / filename},dst=/etc/nginx/{filename},readonly"]
        run([*arguments, "--entrypoint", "nginx", lock["NGINX_IMAGE"], "-t"])

    def preflight(self):
        lock = self.lock(core=True)
        self.offline()
        self.validate_configuration_seal()
        for role in ("blue", "green", "red", "admin") + (("landing",) if self.landing_enabled() else ()):
            self.check_nginx(role, lock)
        try:
            self.compose("up", "-d", "--force-recreate", "--pull", "never", "--wait", "--wait-timeout", "360", "clamav")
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
        result = json.loads(run(["docker", "compose", "--env-file", self.compose_env, "-f", HERE / "compose.yaml", "run", "--rm", "--no-deps",
                                 "--volume", f"{scratch}:/export", "--entrypoint", "sfss-admin", "core", command,
                                 "--data-dir", "/srv/sfss-inbound", "--output", "/export/artifact"], capture=True))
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
        scratch = self.state / "restore-inputs" / uuid.uuid4().hex
        scratch.mkdir(parents=True, mode=0o755)
        staged = scratch / "archive.tar"
        shutil.copyfile(source, staged)
        os.chmod(staged, 0o400)
        run(["docker", "run", "--rm", "--network", "none", "--read-only", "--user", "0:0", "--cap-drop", "ALL",
             "--cap-add", "CHOWN", "--mount", f"type=bind,src={staged},dst=/archive", lock["PYTHON_IMAGE"],
             "python", "-c", "import os; os.chown('/archive',10001,10001)"])
        self.prepare_new_directory(destination)
        args = ["docker", "run", "--rm", "--network", "none", "--read-only", "--user", "10001:10001", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges:true", "--tmpfs", "/tmp:rw,noexec,nosuid,size=128m,uid=10001,gid=10001,mode=0700",
                "--mount", f"type=bind,src={staged},dst=/archive.tar,readonly", "--mount", f"type=bind,src={destination},dst=/srv",
                "--entrypoint", "sfss-admin", lock["CORE_IMAGE"]]
        result = json.loads(run([*args, "restore", "--archive", "/archive.tar", "--target", "/srv/sfss-inbound",
                                 "--expected-sha256", expected_sha256], capture=True))
        verification = json.loads(run([*args, "verify", "--data-dir", "/srv/sfss-inbound"], capture=True))
        return {**result, "output":str(destination / "sfss-inbound"), "verification":verification,
                "source_data_preserved":True, "source_archive_sha256":sha(source)}

    def operate(self, command, output=None, offline_images=False, compose_override=None):
        if compose_override and command not in ("apply-clamav", "enable-s3"):
            raise ValueError("--compose-override is available only with apply-clamav or update-domain")
        if command == "apply-clamav": return self.apply_clamav(compose_override)
        if command == "enable-s3": return self.enable_s3(compose_override)
        if command == "lock-images": return self.lock_images(offline=offline_images)
        if command in ("lock-s3", "lock-sso"):
            return self.lock_image(offline=offline_images, prefix="S3" if command == "lock-s3" else "SSO")
        if command == "prepare": return self.prepare()
        if command == "build": return self.build()
        self.lock(core=True)
        if command == "initialize":
            self.offline()
            result = self.admin("initialize", "--data-dir", "/srv/sfss-inbound")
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env", required=True, help="literal deployment answers file")
    parser.add_argument("command", choices=("lock-images", "lock-s3", "lock-sso", "prepare", "build", "initialize", "fingerprint", "refresh-signatures", "preflight", "up", "down", "status", "backup", "export-audit", "restore", "apply-clamav", "enable-s3", "update-domain"))
    parser.add_argument("--compose-override", help="explicit extra Compose file for configuration changes (e.g. isolated QA networks)")
    parser.add_argument("--zone", choices=("admin", "green", "red"))
    parser.add_argument("--domain", help="new gateway DNS hostname")
    parser.add_argument("--certificate", help="new PEM server certificate chain")
    parser.add_argument("--private-key", help="matching unencrypted PEM private key")
    parser.add_argument("--output")
    parser.add_argument("--archive")
    parser.add_argument("--expected-sha256")
    parser.add_argument("--offline-images", action="store_true", help="lock existing reviewed registry-digest images without pulling (lock-images only)")
    args = parser.parse_args()
    try:
        if args.offline_images and args.command not in ("lock-images", "lock-s3", "lock-sso"):
            raise ValueError("--offline-images is available only with lock-images/lock-s3/lock-sso")
        if args.compose_override and args.command not in ("apply-clamav", "enable-s3", "update-domain"):
            raise ValueError("--compose-override is available only with apply-clamav, enable-s3 or update-domain")
        if args.command != "update-domain" and any((args.zone, args.domain, args.certificate, args.private_key)):
            raise ValueError("domain options are available only with update-domain")
        deployment = Deployment(args.env)
        deployment.state.mkdir(parents=True, exist_ok=True, mode=0o755)
        lock_path = deployment.state / ".operation.lock"
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "r+") as guard:
            fcntl.flock(guard.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            if args.command == "update-domain":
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

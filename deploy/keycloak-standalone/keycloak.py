#!/usr/bin/env python3
"""独立部署的 Keycloak：从裸机到可用的身份服务，并为应用（例如 SFSS）准备 OIDC 客户端。

    keycloak.sh --env keycloak.env <command> [options]

按顺序执行：
  check-host     只读体检：应答文件、操作系统、Docker、目录、端口、DNS、口令文件
  bootstrap      安装 Docker Engine 与 Compose，创建部署目录（需要 root，可重复执行）
  certs request  为 AD CS 签发的证书生成本机私钥与 CSR，并产出提交用的 Windows 批处理
  certs import   校验取回的证书并安装到 TLS 输入目录
  deploy         锁定镜像 → 预构建 Keycloak 镜像 → 初始化数据目录 → 启动 → 验证
  sfss-client    在 realm 中创建或更新 SFSS 的机密客户端，并导出客户端密钥

运行维护：verify | status | start | stop | backup

本服务不依赖任何应用：应用只需要 issuer 地址、客户端 ID、客户端密钥和回调地址。
管理员口令与数据库口令只从宿主机上的私有文件读取。
"""
import argparse
import hashlib
import ipaddress
import importlib.util
import json
import os
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlencode

HERE = Path(__file__).resolve().parent


def _shared(name, path):
    """同一进程内只加载一次：两个部署包与测试用的是同一份函数和异常类对象。"""
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, path)
        sys.modules[name] = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sys.modules[name])
    return sys.modules[name]

COMMON = _shared("sfss_deploy_common", HERE.parent / "deploy_common.py")
DeployError, log, require, sh = COMMON.DeployError, COMMON.log, COMMON.require, COMMON.sh

PROJECT = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
HOSTNAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
DIGEST = re.compile(r"[^\s]+@sha256:[0-9a-f]{64}")
CALLBACK = re.compile(r"https://[^\s,]+/v1/auth/sso/callback")
# 一次性特权容器：建立数据目录与证书副本的属主和权限；之后核心服务不再需要写权限提升。
LAYOUT_SCRIPT = """set -eu
mkdir -p /state/keycloak-data /state/postgres-data /state/tls
chown 1000:0 /state/keycloak-data && chmod 0700 /state/keycloak-data
chown "$POSTGRES_UID:$POSTGRES_GID" /state/postgres-data && chmod 0700 /state/postgres-data
install -m 0444 /input/server.pem /state/tls/server.pem
install -m 0400 /input/server-key.pem /state/tls/server-key.pem
chown 1000:0 /state/tls/server.pem /state/tls/server-key.pem
"""


class Keycloak:
    def __init__(self, answers):
        self.answers = Path(answers).absolute()
        self.values = COMMON.read_answers(self.answers)
        for key in ("COMPOSE_PROJECT_NAME", "HOST_STATE_DIR", "HOST_TLS_DIR", "STACK_DIR", "KEYCLOAK_HOSTNAME", "BIND_ADDRESS",
                    "HTTPS_PORT", "KEYCLOAK_IMAGE_SOURCE", "POSTGRES_IMAGE_SOURCE", "DB_NAME", "DB_USER", "SFSS_REALM",
                    "SFSS_CLIENT_ID", "SFSS_REDIRECT_URIS", "KEYCLOAK_ADMIN_USERNAME", "KEYCLOAK_ADMIN_PASSWORD_FILE",
                    "DB_PASSWORD_FILE", "SFSS_CLIENT_SECRET_OUTPUT"):
            require(self.values.get(key, "").strip(), f"{key} is required in the answers")
        project = self.values["COMPOSE_PROJECT_NAME"]
        require(PROJECT.fullmatch(project), "COMPOSE_PROJECT_NAME must be lowercase letters, digits, _ or - (max 63)")
        self.hostname = self.values["KEYCLOAK_HOSTNAME"].strip().lower()
        require(HOSTNAME.fullmatch(self.hostname), "KEYCLOAK_HOSTNAME must be a DNS hostname without scheme, port or path")
        self.bind = self.values["BIND_ADDRESS"].strip()
        try:
            ipaddress.ip_address(self.bind)
        except ValueError as exc:
            raise DeployError("BIND_ADDRESS must be a single IP address") from exc
        port = self.values["HTTPS_PORT"].strip()
        require(port.isdigit() and (int(port) == 443 or 1024 <= int(port) <= 65535), "HTTPS_PORT must be 443 or between 1024 and 65535")
        self.port = int(port)
        self.origin = f"https://{self.hostname}" + (f":{self.port}" if self.port != 443 else "")
        for key in ("DB_NAME", "DB_USER", "SFSS_REALM", "SFSS_CLIENT_ID", "KEYCLOAK_ADMIN_USERNAME"):
            require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}", self.values[key].strip()),
                    f"{key} must be letters, digits, dots, underscores or hyphens")
        self.redirect_uris = [item.strip() for item in self.values["SFSS_REDIRECT_URIS"].split(",") if item.strip()]
        require(self.redirect_uris and all(CALLBACK.fullmatch(item) for item in self.redirect_uris),
                "SFSS_REDIRECT_URIS must list exact https://<host>[:port]/v1/auth/sso/callback addresses")
        self.state = COMMON.canonical_dir(self.values, "HOST_STATE_DIR")
        self.tls_input = COMMON.canonical_dir(self.values, "HOST_TLS_DIR")
        self.stack_dir = COMMON.canonical_dir(self.values, "STACK_DIR")
        repository = HERE.parent.parent
        for path in (self.state, self.stack_dir):
            require(path != repository and repository not in path.parents, f"{path} must be outside the source repository")
        for left, right in ((self.state, self.stack_dir), (self.tls_input, self.stack_dir)):
            same_tree = left == right or left in right.parents or right in left.parents
            require(not same_tree, "STACK_DIR must be a separate tree from the state and TLS directories")
        self.secret_output = Path(self.values["SFSS_CLIENT_SECRET_OUTPUT"].strip())
        require(self.secret_output.is_absolute() and self.stack_dir in self.secret_output.parents,
                "SFSS_CLIENT_SECRET_OUTPUT must be an absolute path inside STACK_DIR")
        self.config = self.state / "config"
        self.lock_path = self.config / "images.lock.json"
        self.compose_env = self.config / "compose.env"
        self.ca_file = Path(self.values["TRUSTED_CA_FILE"]).absolute() if self.values.get("TRUSTED_CA_FILE", "").strip() else None

    # ---- 基础 -----------------------------------------------------------
    def ensure_workspace(self, *names):
        """只在实际写文件的命令里创建私有工作目录；check-host 保持只读。"""
        for path in (self.stack_dir, *(self.stack_dir / name for name in names)):
            path.mkdir(parents=True, exist_ok=True, mode=0o700)
            path.chmod(0o700)

    @property
    def entries(self):
        return [("keycloak", self.hostname)]

    def lock(self):
        if not self.lock_path.is_file():
            raise DeployError("images are not locked yet: run 'deploy'")
        return json.loads(self.lock_path.read_text())

    def compose(self, *arguments, check=True):
        self.lock()
        return sh(["docker", "compose", "--env-file", self.compose_env, "-f", HERE / "compose.yaml", *arguments], check=check)

    def containers(self):
        result = self.compose("ps", "--all", "--format", "json", check=False)
        if result.returncode or not result.stdout.strip():
            return {}
        text = result.stdout.decode()
        rows = json.loads(text) if text.strip().startswith("[") else [json.loads(line) for line in text.splitlines()]
        return {row["Service"]: row for row in rows}

    def api(self, method, path, token=None, body=None, form=None):
        headers, data = {}, None
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if form is not None:
            data = urlencode(form).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        status, _headers, payload, _peer = COMMON.https_request(
            self.bind, self.port, self.hostname, path, self.ca_file, method, headers, data)
        document = json.loads(payload) if payload.strip().startswith((b"{", b"[")) else {}
        return status, document

    def wait_ready(self, seconds=180):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            try:
                status, document = self.api("GET", "/realms/master/.well-known/openid-configuration")
                if status == 200 and document.get("issuer") == self.origin + "/realms/master":
                    return
            except (OSError, ValueError):
                pass                                   # 仍在启动
            time.sleep(3)
        raise DeployError(f"Keycloak did not publish its discovery at {self.origin} within {seconds} seconds")

    # ---- check-host -----------------------------------------------------
    def check_host(self):
        step = COMMON.step
        step("应答文件")
        log(f"answers parsed: {self.answers}")
        print(f"     project={self.values['COMPOSE_PROJECT_NAME']}  origin={self.origin}")
        for label, uri in enumerate(self.redirect_uris, 1):
            print(f"     SFSS callback {label}: {uri}")
        paths = [("state", self.state), ("TLS input", self.tls_input), ("stack", self.stack_dir)]
        ports = [("HTTPS", self.port)]
        findings = COMMON.host_audit(self.values, paths, ports, [("Keycloak", self.hostname)], self.bind,
                                     int(self.values.get("MIN_FREE_BYTES", str(20 * 2**30))))
        step("部署输入")
        record = lambda level, message: findings.append((level, message)) or print(f"{level}: {message}", flush=True)
        for key, label in (("KEYCLOAK_ADMIN_PASSWORD_FILE", "Keycloak admin password"), ("DB_PASSWORD_FILE", "database password")):
            try:
                COMMON.private_file(self.values, key, label=label)
                record("PASS", f"{label} file {self.values[key]} is private and valid")
            except DeployError as exc:
                record("FAIL", str(exc))
        if self.ca_file:
            try:
                count = len(COMMON.read_certificates(self.ca_file))
                record("PASS", f"enterprise CA bundle {self.ca_file}: {count} certificate(s)")
            except (DeployError, OSError) as exc:
                record("FAIL", str(exc))
        else:
            record("WARN", "TRUSTED_CA_FILE is not set: only publicly trusted certificates will verify")
        installed = all((self.tls_input / name).is_file() for name in ("server.pem", "server-key.pem"))
        record("PASS" if installed else "WARN",
               "certificate installed" if installed else "certificate not installed yet (certs request + certs import)")
        step("结果")
        require(not COMMON.report(findings), "check-host found blocking problems")
        log("check-host passed")

    # ---- bootstrap ------------------------------------------------------
    def bootstrap(self):
        COMMON.install_docker(self.values.get("DOCKER_INSTALL_MODE", "none").strip().lower(),
                              self.values.get("OFFLINE_PACKAGE_DIR", ""))
        engine, compose = COMMON.ensure_docker()
        for path, mode in ((self.state, 0o755), (self.tls_input, 0o755), (self.config, 0o755)):
            path.mkdir(parents=True, exist_ok=True, mode=mode)
            path.chmod(mode)
        self.ensure_workspace("keystore", "enrollment", "export")
        log(f"bootstrap complete: Docker Engine {engine}, Compose {compose}")
        log(f"open inbound port {self.port}/tcp on the host firewall for every network whose users must sign in")
        log("outbound: Keycloak must reach the enterprise directory (LDAPS 636) if user federation is configured")

    # ---- certificates ---------------------------------------------------
    def certs_request(self, regenerate=False):
        self.ensure_workspace("keystore", "enrollment")
        if regenerate:
            self.values["REGENERATE_KEYS"] = "1"
        COMMON.adcs_request(self.stack_dir / "enrollment/outbox", self.stack_dir / "keystore", self.entries, self.values,
                            "keycloak.sh --env <keycloak.env>",
                            "把根 CA 与全部中间 CA 按签发顺序合并成一个 PEM 文件，路径填在应答文件的 `TRUSTED_CA_FILE`："
                            f"`{self.ca_file or '<set TRUSTED_CA_FILE in the answers>'}`。它用于校验本机签发的证书，"
                            "以及本工具与 Keycloak 管理接口之间的 HTTPS。")

    def certs_import(self, inbox):
        self.ensure_workspace("keystore", "enrollment")
        staged = COMMON.adcs_import(inbox, self.stack_dir / "keystore", self.entries, self.ca_file,
                                    int(self.values.get("MIN_CERT_DAYS", "14")))
        pem, key, facts = staged["keycloak"]
        COMMON.step("安装到 TLS 输入目录")
        COMMON.install_server_certificate(self.tls_input, pem, key)
        COMMON.write_private(self.stack_dir / "enrollment/imported.json", json.dumps(
            {"subject": facts["subject"], "issuer": facts["issuer"], "not_after": facts["not_after"].strftime("%Y-%m-%d"),
             "sha256": facts["fingerprint"]}, indent=2) + "\n")
        log(f"certificate installed: {facts['subject']} valid until {facts['not_after']:%Y-%m-%d}")

    # ---- deploy ---------------------------------------------------------
    def pin(self, source, offline):
        require(":" in source or "@" in source, f"{source}: image sources require an explicit version or digest")
        require("CHANGE-ME" not in source and not source.endswith(":latest"), f"{source}: 'latest' is not an immutable source")
        if not offline:
            sh(["docker", "pull", source])
        document = json.loads(sh(["docker", "image", "inspect", source]).stdout)[0]
        repository = source.split("@", 1)[0].rsplit(":", 1)[0]
        digest = next((item for item in document.get("RepoDigests", []) if item.split("@", 1)[0] == repository), None)
        require(digest and DIGEST.fullmatch(digest), f"registry digest unavailable for {source}")
        return {"image": digest, "id": document["Id"], "source": source}

    def deploy(self, offline=False):
        self.ensure_workspace()
        if self.lock_path.exists():
            raise DeployError("this state directory already holds a deployment; use 'start' or 'status'")
        COMMON.step("校验输入")
        pem, key = self.tls_input / "server.pem", self.tls_input / "server-key.pem"
        require(pem.is_file() and key.is_file(), "certificate is missing: run 'certs request' and 'certs import' first")
        leaf, _returned = COMMON.leaf_matching(pem, key)
        COMMON.check_server_certificate(leaf, self.hostname, key, self.ca_file, int(self.values.get("MIN_CERT_DAYS", "14")))
        admin_password = COMMON.private_file(self.values, "KEYCLOAK_ADMIN_PASSWORD_FILE", label="Keycloak admin password")
        database_password = COMMON.private_file(self.values, "DB_PASSWORD_FILE", label="database password")
        COMMON.step("锁定镜像")
        locked = {"KEYCLOAK": self.pin(self.values["KEYCLOAK_IMAGE_SOURCE"].strip(), offline),
                  "POSTGRES": self.pin(self.values["POSTGRES_IMAGE_SOURCE"].strip(), offline)}
        # 官方 PostgreSQL 镜像默认以 root 启动、再由入口脚本降权；这里改为直接以镜像内的 postgres 账号运行
        # （入口脚本在非 root 下会跳过降权），因此容器的根文件系统可以只读、能力可以全部移除。
        # 该账号的 UID 取自镜像本身：Debian 版为 999，Alpine 版为 70。
        def image_identity(option):
            return sh(["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--entrypoint", "id",
                       locked["POSTGRES"]["image"], option, "postgres"]).stdout.decode().strip()
        postgres_user = {"uid": image_identity("-u"), "gid": image_identity("-g")}
        require(all(re.fullmatch(r"[0-9]{1,9}", value) and value != "0" for value in postgres_user.values()),
                f"the PostgreSQL image must provide an unprivileged postgres account (found {postgres_user})")
        COMMON.step("预构建 Keycloak 镜像（固化健康检查与数据库驱动）")
        tag = f"sfss-keycloak:{self.values['COMPOSE_PROJECT_NAME']}"
        # 构建上下文是本目录，Dockerfile.keycloak.dockerignore 只放行 HealthProbe.java
        sh(["docker", "build", "--build-arg", f"KEYCLOAK_IMAGE={locked['KEYCLOAK']['image']}", "-t", tag,
            "-f", HERE / "Dockerfile.keycloak", HERE])
        locked["KEYCLOAK_BUILT"] = {"id": sh(["docker", "image", "inspect", tag, "--format", "{{.Id}}"]).stdout.decode().strip()}
        # 目录必须由部署工具自己创建：若留给 Docker 在挂载时自动创建，属主会是 root，之后的普通操作会失败。
        self.state.mkdir(parents=True, exist_ok=True, mode=0o755)
        self.config.mkdir(exist_ok=True, mode=0o755)
        COMMON.step("初始化数据目录与证书副本")
        sh(["docker", "run", "--rm", "--network", "none", "--read-only", "--user", "0:0", "--cap-drop", "ALL",
            "--cap-add", "CHOWN", "--cap-add", "FOWNER", "--cap-add", "DAC_OVERRIDE", "--security-opt", "no-new-privileges:true",
            "--env", f"POSTGRES_UID={postgres_user['uid']}", "--env", f"POSTGRES_GID={postgres_user['gid']}",
            "--mount", f"type=bind,src={self.state},dst=/state", "--mount", f"type=bind,src={self.tls_input},dst=/input,readonly",
            locked["POSTGRES"]["image"], "sh", "-c", LAYOUT_SCRIPT])
        items = {key: value for key, value in self.values.items()
                 if key in ("COMPOSE_PROJECT_NAME", "HOST_STATE_DIR", "BIND_ADDRESS", "HTTPS_PORT", "DB_NAME", "DB_USER",
                            "FRONTEND_SUBNET", "DATABASE_SUBNET", "KEYCLOAK_ADMIN_USERNAME")}
        items.update({"KEYCLOAK_ORIGIN": self.origin, "KEYCLOAK_ADMIN_PASSWORD": admin_password, "DB_PASSWORD": database_password,
                      "KEYCLOAK_IMAGE": locked["KEYCLOAK_BUILT"]["id"], "POSTGRES_IMAGE": locked["POSTGRES"]["image"],
                      "POSTGRES_UID": postgres_user["uid"], "POSTGRES_GID": postgres_user["gid"]})
        COMMON.write_private(self.compose_env, "".join(f"{key}={value}\n" for key, value in sorted(items.items())))
        COMMON.write_private(self.lock_path, json.dumps(locked, sort_keys=True, indent=2) + "\n")
        COMMON.step("启动")
        self.compose("up", "-d", "--pull", "never", "--wait", "--wait-timeout", "300")
        self.wait_ready()
        self.verify()

    # ---- SFSS client ----------------------------------------------------
    def sfss_client(self, rotate=False):
        self.ensure_workspace("export")
        realm, client_id = self.values["SFSS_REALM"].strip(), self.values["SFSS_CLIENT_ID"].strip()
        self.wait_ready()
        COMMON.step("管理员登录")
        password = COMMON.private_file(self.values, "KEYCLOAK_ADMIN_PASSWORD_FILE", label="Keycloak admin password")
        status, token = self.api("POST", "/realms/master/protocol/openid-connect/token", form={
            "grant_type": "password", "client_id": "admin-cli", "username": self.values["KEYCLOAK_ADMIN_USERNAME"].strip(),
            "password": password})
        require(status == 200 and token.get("access_token"), f"Keycloak admin authentication failed (HTTP {status})")
        token = token["access_token"]
        COMMON.step("realm")
        status, _ = self.api("GET", f"/admin/realms/{realm}", token)
        if status == 404:
            status, _ = self.api("POST", "/admin/realms", token, body={"realm": realm, "enabled": True, "sslRequired": "all"})
            require(status in (200, 201), f"creating realm {realm} failed (HTTP {status})")
            log(f"realm {realm} created")
        else:
            require(status == 200, f"realm {realm} is not readable (HTTP {status})")
            log(f"realm {realm} exists")
        COMMON.step(f"客户端 {client_id}")
        status, found = self.api("GET", f"/admin/realms/{realm}/clients?clientId={client_id}", token)
        require(status == 200, f"listing clients failed (HTTP {status})")
        settings = {"clientId": client_id, "name": "SFSS web portals", "enabled": True, "protocol": "openid-connect",
                    "publicClient": False, "standardFlowEnabled": True, "implicitFlowEnabled": False,
                    "directAccessGrantsEnabled": False, "clientAuthenticatorType": "client-secret",
                    "redirectUris": self.redirect_uris, "webOrigins": [], "consentRequired": False,
                    "fullScopeAllowed": False, "attributes": {"pkce.code.challenge.method": "S256"}}
        if not found:
            status, _ = self.api("POST", f"/admin/realms/{realm}/clients", token, body={**settings, "secret": secrets.token_hex(32)})
            require(status in (200, 201), f"creating client {client_id} failed (HTTP {status})")
            log("client created (authorization code flow with PKCE S256, exact redirect URIs, no password grant)")
        else:
            current = dict(found[0])
            current.update(settings)
            if rotate:
                current["secret"] = secrets.token_hex(32)
            status, _ = self.api("PUT", f"/admin/realms/{realm}/clients/{current['id']}", token, body=current)
            require(status == 204, f"updating client {client_id} failed (HTTP {status})")
            log("client updated; the secret was regenerated" if rotate else "client updated; the existing secret is kept")
        status, found = self.api("GET", f"/admin/realms/{realm}/clients?clientId={client_id}", token)
        require(status == 200 and len(found) == 1, "the client could not be read back")
        status, secret = self.api("GET", f"/admin/realms/{realm}/clients/{found[0]['id']}/client-secret", token)
        require(status == 200 and secret.get("value"), f"reading the client secret failed (HTTP {status})")
        COMMON.write_private(self.secret_output, secret["value"] + "\n")
        log(f"client secret exported to {self.secret_output} (mode 0600)")
        print("\nHand these values to the application deployment (for SFSS: the answers file):\n"
              f"  SFSS_SSO_ISSUER_URL             = {self.origin}/realms/{realm}\n"
              f"  SFSS_SSO_CLIENT_ID              = {client_id}\n"
              f"  SFSS_SSO_REDIRECT_URIS          = {','.join(self.redirect_uris)}\n"
              f"  SFSS_SSO_CLIENT_SECRET_SOURCE   = <copy of {self.secret_output.name} on the SFSS host, mode 0600>\n", flush=True)

    # ---- verify 与维护 ---------------------------------------------------
    def verify(self):
        results = []

        def record(ok, message):
            results.append(ok)
            print(f"{'PASS' if ok else 'FAIL'}: {message}", flush=True)

        COMMON.step("容器")
        rows = self.containers()
        for name in ("keycloak", "postgres"):
            row = rows.get(name) or {}
            record(row.get("State") == "running" and row.get("Health") in (None, "", "healthy"),
                   f"container {name} is running and healthy ({row.get('Status', 'absent')})")
        COMMON.step("证书与发现文档")
        try:
            _status, _headers, _body, peer = COMMON.https_request(self.bind, self.port, self.hostname, "/", self.ca_file)
            remaining = COMMON.days_left(peer)
            record(remaining >= 30, f"{self.hostname} presents a trusted certificate valid {remaining} more days")
        except (OSError, ValueError) as exc:
            record(False, f"TLS check failed for {self.hostname}: {exc}")
        try:
            status, document = self.api("GET", "/realms/master/.well-known/openid-configuration")
            record(status == 200 and document.get("issuer") == self.origin + "/realms/master",
                   f"Keycloak publishes {self.origin}/realms/master (HTTP {status})")
            for name in ("authorization_endpoint", "token_endpoint", "userinfo_endpoint"):
                record(str(document.get(name, "")).startswith(self.origin + "/"), f"{name} uses the configured origin")
        except (OSError, ValueError) as exc:
            record(False, f"discovery document is unavailable: {exc}")
        COMMON.step("管理控制台")
        try:
            status, _headers, _body, _peer = COMMON.https_request(self.bind, self.port, self.hostname, "/admin/", self.ca_file)
            record(status in (200, 302), f"administration console answers over HTTPS (HTTP {status})")
        except (OSError, ValueError) as exc:
            record(False, f"administration console is unreachable: {exc}")
        COMMON.step("结果")
        require(all(results), f"verify failed: {results.count(False)} of {len(results)} checks did not pass")
        log(f"verify passed: {len(results)} checks")

    def start(self):
        self.compose("up", "-d", "--pull", "never", "--wait", "--wait-timeout", "300")
        self.wait_ready()
        self.verify()

    def stop(self, grace=60):
        if self.containers():
            self.compose("stop", "-t", str(grace))
        log("services stopped; persistent data is preserved")

    def status(self):
        rows = self.containers()
        if not rows:
            log("no containers exist for this deployment")
            return
        for name in sorted(rows):
            log(f"  {name:<10} {rows[name].get('State', '?'):<10} {rows[name].get('Status', '')}")

    def backup(self, output):
        output = Path(output)
        require(output.is_absolute() and not output.exists(), "--output must be a new absolute path")
        output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with open(os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as stream:
            result = subprocess.run([str(item) for item in self.compose_command(
                "exec", "-T", "postgres", "pg_dump", "-U", self.values["DB_USER"].strip(), "-d",
                self.values["DB_NAME"].strip(), "-Fc")], stdout=stream, stderr=subprocess.PIPE, env=COMMON.environment())
        require(result.returncode == 0, f"pg_dump failed: {result.stderr.decode(errors='replace')[-300:]}")
        log(f"database backup written to {output} ({output.stat().st_size} bytes, sha256 {hashlib.sha256(output.read_bytes()).hexdigest()})")
        log("restore with: docker compose ... exec -T postgres pg_restore -U <user> -d <db> --clean --if-exists < backup")

    def compose_command(self, *arguments):
        self.lock()
        return ["docker", "compose", "--env-file", self.compose_env, "-f", HERE / "compose.yaml", *arguments]


COMMANDS = {
    "check-host": "只读体检：应答文件、操作系统、Docker、目录、端口、DNS、口令文件",
    "bootstrap": "安装 Docker 与 Compose（DOCKER_INSTALL_MODE 决定来源），创建部署目录；需要 root；可重复执行",
    "certs request": "生成 AD CS 证书的本机私钥与 CSR，并产出提交用的 submit.cmd 与说明",
    "certs import": "校验 AD CS 签发的证书并安装到 TLS 输入目录（--inbox 目录）",
    "deploy": "首次部署：锁定镜像、预构建 Keycloak 镜像、初始化数据目录、启动、验证",
    "sfss-client": "在 realm 中创建或更新 SFSS 的机密客户端并导出客户端密钥（--rotate-secret 重新生成密钥）",
    "verify": "部署后验证：容器、证书、发现文档、管理控制台",
    "status": "列出容器状态",
    "start": "启动服务并验证",
    "stop": "停止服务（保留容器与数据；--grace 秒）",
    "backup": "在线导出数据库备份（pg_dump 自定义格式，--output 新文件）",
}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Standalone Keycloak deployment", formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--env", required=True, help="literal answers file (see keycloak.env.example)")
    commands = parser.add_subparsers(dest="command", required=True, metavar="command")
    for name, help_text in COMMANDS.items():
        sub = commands.add_parser(name, help=help_text, description=help_text)
        if name == "certs request":
            sub.add_argument("--regenerate-keys", action="store_true", help="discard the existing private key and generate a new one")
        if name == "certs import":
            sub.add_argument("--inbox", required=True, help="directory holding keycloak.cer/.crt/.pem/.p7b returned by the CA")
        if name == "deploy":
            sub.add_argument("--offline-images", action="store_true", help="lock already imported images without pulling")
        if name == "sfss-client":
            sub.add_argument("--rotate-secret", action="store_true", help="generate a new client secret and print the new value's file")
        if name == "stop":
            sub.add_argument("--grace", type=int, default=60)
        if name == "backup":
            sub.add_argument("--output", required=True, help="new absolute path of the backup file")
    args = parser.parse_args(argv)
    try:
        keycloak = Keycloak(args.env)
        if args.command == "check-host":
            keycloak.check_host()
        elif args.command == "bootstrap":
            keycloak.bootstrap()
        elif args.command == "certs request":
            keycloak.certs_request(args.regenerate_keys)
        elif args.command == "certs import":
            keycloak.certs_import(Path(args.inbox).absolute())
        elif args.command == "deploy":
            keycloak.deploy(args.offline_images)
        elif args.command == "sfss-client":
            keycloak.sfss_client(args.rotate_secret)
        elif args.command == "verify":
            keycloak.verify()
        elif args.command == "status":
            keycloak.status()
        elif args.command == "start":
            keycloak.start()
        elif args.command == "stop":
            keycloak.stop(args.grace)
        elif args.command == "backup":
            keycloak.backup(args.output)
    except DeployError as exc:
        print(f"\nERROR: {exc}", file=sys.stderr, flush=True)
        return 1
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"\nERROR: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

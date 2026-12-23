"""Shared building blocks for the SFSS and the standalone Keycloak deployment kits.

Both kits are run on separate hosts and share nothing at runtime; they only reuse these
file-system, certificate, host and HTTPS helpers. Nothing here talks to SFSS or Keycloak.
"""
import base64
import datetime
import json
import os
import re
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from http.client import HTTPResponse
from pathlib import Path

CERTIFICATE_FORMAT = "%b %d %H:%M:%S %Y %Z"
KEY_SIZES = {"rsa-2048": ("RSA", ["-pkeyopt", "rsa_keygen_bits:2048"]),
             "rsa-3072": ("RSA", ["-pkeyopt", "rsa_keygen_bits:3072"]),
             "ec-p256": ("EC", ["-pkeyopt", "ec_paramgen_curve:P-256", "-pkeyopt", "ec_param_enc:named_curve"])}
SUBJECT_ATTRIBUTES = ("C", "ST", "L", "O", "OU")
DOCKER_MODES = ("none", "distro", "docker-repo", "offline")


class DeployError(Exception):
    """A failed precondition or verification; the message is safe to show to the operator."""


def log(message):
    print(f"[deploy] {message}", flush=True)


def step(message):
    print(f"\n==> {message}", flush=True)


def require(condition, message):
    if not condition:
        raise DeployError(message)


# ---------------------------------------------------------------------------
# 进程与应答文件
# ---------------------------------------------------------------------------

def environment():
    allowed = {"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "DOCKER_HOST", "DOCKER_CONTEXT",
               "DOCKER_CONFIG", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"}
    values = {key: value for key, value in os.environ.items() if key in allowed}
    # openssl 的日期与名称输出必须与解析格式一致
    values.update({"LC_ALL": "C", "LANG": "C"})
    return values


PROGRESS_LINE = re.compile(r"^\s*(?:Container|Network|Volume)\s+\S+\s+\S+\s*$")


def failure_lines(result, limit=8):
    """一条失败命令的输出里，最后几行中“是原因”的那些。

    Docker Compose 的进度行（“ Container …-core-run-1a2b  Creating”）写在标准错误上，一条命令失败时往往正好排在
    最后。有别的行时去掉进度行；只剩进度行时原样给出（容器停在哪一步也是线索）。
    """
    lines = (result.stdout + result.stderr).decode("utf-8", "replace").strip().splitlines()
    said = [line for line in lines if not PROGRESS_LINE.match(line)]
    return (said or lines)[-limit:]


def explained(result, limit=6):
    """manage.sh 这类命令失败时的说明：它写在标准输出最后一行 JSON 里的 detail 放在最前，其后是最多三行其它输出。

    此前把标准输出和标准错误首尾相接再取最后几行：compose 的进度行在标准错误上，恰好把标准输出里的原因挤出
    屏幕。2026-12-21 生产上一次原地升级失败，屏幕上只剩六行“Container … Creating / Created”。
    """
    lines = failure_lines(result, limit + 3)
    details = []
    for line in lines:
        if not line.startswith("{"):
            continue
        try:
            document = json.loads(line)
        except ValueError:
            continue
        if isinstance(document, dict) and document.get("status") == "error" and str(document.get("detail") or "").strip():
            details.append(str(document["detail"]).strip())
    if not details:
        return lines[-limit:]
    return details + [line for line in lines if not line.startswith("{")][-3:]


def sh(args, data=None, check=True, env=None):
    """运行一个外部命令并捕获输出。check=True 时失败会抛出带原因的 DeployError（附命令与输出的最后几行）。"""
    result = subprocess.run([str(item) for item in args], input=data, capture_output=True,
                            env=env or environment())
    if check and result.returncode:
        raise DeployError(f"command failed ({result.returncode}): {' '.join(str(item) for item in args[:4])} ...\n    "
                          + "\n    ".join(failure_lines(result)))
    return result


def openssl(*args, data=None, check=True):
    return sh(["openssl", *args], data=data, check=check)


def read_answers(path):
    """解析 KEY=value 字面量应答文件：不作为 shell 执行，不支持变量展开，键不得重复。"""
    values = {}
    for number, raw in enumerate(Path(path).read_text().splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if not separator or not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
            raise DeployError(f"{path}: line {number} is not a KEY=value pair")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if any(character in value for character in ("$", "`", "\x00", "\r", "\n", "\"", "'")):
            raise DeployError(f"{path}: line {number} contains characters that are not allowed; use literal values and secret files")
        if key in values:
            raise DeployError(f"{path}: duplicate key {key}")
        values[key] = value
    return values


def canonical_dir(values, key, *, must_exist=False):
    path = Path(values.get(key, "") or "")
    require(path.is_absolute() and path == path.resolve(),
            f"{key} must be an absolute canonical path without symbolic links")
    require(not must_exist or path.is_dir(), f"{key} does not exist: {path}")
    return path


def private_file(values, key, *, minimum=16, maximum=4096, label=None):
    """读取一个仅属主可读写的文件并返回其内容（去掉首尾空白）；口令与客户端密钥都走这里。"""
    name = label or key
    path = Path(values.get(key, "") or "")
    if not path.is_absolute():
        raise DeployError(f"{key} must be an absolute path to a private {name} file")
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | os.O_NONBLOCK)
    except OSError as exc:
        raise DeployError(f"{key} is unavailable") from exc
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o077
                or not minimum <= info.st_size <= maximum):
            raise DeployError(f"{key} must be a private regular file (mode 0600, {minimum}-{maximum} bytes)")
        raw = stream.read(maximum + 1)
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise DeployError(f"{key} must contain ASCII text") from exc
    if len(text) < minimum or any(not 33 <= ord(character) <= 126 for character in text):
        raise DeployError(f"{key} must hold at least {minimum} printable non-space ASCII characters")
    return text


def write_private(path, text, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    with os.fdopen(descriptor, "w") as stream:
        stream.write(text)
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(mode)


def copy_private(source, destination, mode=0o600):
    """把一份私钥复制到位：目标文件一创建就是这个权限，不跟随符号链接。

    此前的写法是 shutil.copyfile 之后 chmod：文件在 open('wb') 时按进程掩码创建（通常是 0644），私钥已经写进去，
    到 chmod 之间别的账号读得到；放进 0755 的目录时更是如此（2026-12 的安全审计）。目标已存在时原地改写。
    """
    source, destination = Path(source), Path(destination)
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    with open(source, "rb") as original, os.fdopen(descriptor, "wb") as target:
        shutil.copyfileobj(original, target)
        target.flush()
        os.fsync(target.fileno())
    destination.chmod(mode)


# ---------------------------------------------------------------------------
# 主机
# ---------------------------------------------------------------------------

def os_release():
    if not Path("/etc/os-release").is_file():
        return {}
    fields = {}
    for line in Path("/etc/os-release").read_text().splitlines():
        key, separator, value = line.partition("=")
        if separator:
            fields[key] = value.strip().strip('"').strip("'")
    return fields


def apt_environment():
    values = environment()
    values.update({"DEBIAN_FRONTEND": "noninteractive"})
    return values


def install_docker(mode, offline_dir=None, extra_packages=()):
    """按 DOCKER_INSTALL_MODE 安装 Docker Engine 与 Compose v2 插件（需要 root）。"""
    require(os.geteuid() == 0, "package installation must run as root")
    require(mode in DOCKER_MODES, "DOCKER_INSTALL_MODE must be one of " + ", ".join(DOCKER_MODES))
    apt = ["apt-get", "-y", "-o", "Acquire::Retries=3"]
    base = ["ca-certificates", "openssl", "python3", *extra_packages]
    if mode == "distro":
        sh(apt[:2] + ["update"] + apt[2:], env=apt_environment())
        sh(apt + ["install"] + base + ["docker.io", "docker-compose-v2"], env=apt_environment())
    elif mode == "docker-repo":
        sh(apt[:2] + ["update"] + apt[2:], env=apt_environment())
        sh(apt + ["install"] + ["ca-certificates", "curl", "gnupg"], env=apt_environment())
        codename = os_release().get("VERSION_CODENAME", "")
        require(codename, "/etc/os-release has no VERSION_CODENAME; use DOCKER_INSTALL_MODE=distro or offline instead")
        key = Path("/etc/apt/keyrings/docker.gpg")
        key.parent.mkdir(mode=0o755, exist_ok=True)
        sh(["gpg", "--dearmor", "--batch", "--yes", "-o", str(key)],
           data=sh(["curl", "-fsSL", "https://download.docker.com/linux/ubuntu/gpg"]).stdout)
        key.chmod(0o644)
        architecture = sh(["dpkg", "--print-architecture"]).stdout.decode().strip()
        Path("/etc/apt/sources.list.d/docker.list").write_text(
            f"deb [arch={architecture} signed-by={key}] https://download.docker.com/linux/ubuntu {codename} stable\n")
        sh(apt[:2] + ["update"] + apt[2:], env=apt_environment())
        sh(apt + ["install"] + base + ["docker-ce", "docker-ce-cli", "containerd.io",
                                       "docker-buildx-plugin", "docker-compose-plugin"], env=apt_environment())
    elif mode == "offline":
        offline = Path(offline_dir or "")
        require(offline.is_absolute() and offline.is_dir(), "OFFLINE_PACKAGE_DIR must be an existing absolute directory")
        packages = sorted(offline.glob("*.deb"))
        require(packages, f"no .deb packages found in {offline}")
        sh(apt + ["install", *base, *packages], env=apt_environment())
    for tool in ("openssl", "docker"):
        require(shutil.which(tool), f"{tool} is required but not installed (DOCKER_INSTALL_MODE=none leaves it to the organization)")


def ensure_docker(start_service=True, wait_seconds=60):
    """启动 Docker 服务（在 systemd 主机上），等到守护进程可用，并确认 Compose v2 插件存在。"""
    if start_service and Path("/proc/1/comm").is_file() and Path("/proc/1/comm").read_text().strip() == "systemd":
        sh(["systemctl", "enable", "--now", "docker"])
    deadline = time.monotonic() + wait_seconds
    while True:
        server = sh(["docker", "info", "--format", "{{.ServerVersion}}"], check=False)
        if server.returncode == 0:
            break
        require(time.monotonic() < deadline, "the Docker daemon did not become ready")
        time.sleep(2)
    version = compose_plugin_version()
    # “v2 插件”指以 `docker compose` 调用的插件（区别于旧版独立的 docker-compose 1.x），其版本号已继续增长到 2 以上。
    require(compose_plugin_supported(version), f"the Docker Compose plugin (v2 or newer) is required (found '{version or 'missing'}')")
    return server.stdout.decode().strip(), version


def compose_plugin_version():
    result = sh(["docker", "compose", "version", "--short"], check=False)
    return result.stdout.decode().strip() if result.returncode == 0 else ""


def compose_plugin_supported(version):
    major = version.split(".", 1)[0]
    return major.isdigit() and int(major) >= 2


# ---------------------------------------------------------------------------
# 证书
# ---------------------------------------------------------------------------

def pem_blocks(raw):
    return [block.decode("ascii").replace("\r\n", "\n").rstrip("\n") + "\n"
            for block in re.findall(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\r?\n?", raw, re.S)]


def read_certificates(path):
    """接受 PEM、DER、PKCS#7 或纯 Base-64 的证书文件，返回 PEM 列表（文件中的顺序）。"""
    raw = Path(path).read_bytes()
    blocks = pem_blocks(raw)
    if blocks:
        return blocks
    candidates = [raw]
    compact = re.sub(rb"\s+", b"", raw)
    try:
        candidates.append(base64.b64decode(compact, validate=True))
    except (ValueError, base64.binascii.Error):
        pass
    for candidate in candidates:
        single = openssl("x509", "-inform", "DER", "-in", "/dev/stdin", data=candidate, check=False)
        if single.returncode == 0:
            return pem_blocks(single.stdout)
        chain = openssl("pkcs7", "-inform", "DER", "-print_certs", data=candidate, check=False)
        if chain.returncode == 0 and pem_blocks(chain.stdout):
            return pem_blocks(chain.stdout)
    raise DeployError(f"{path}: not a recognizable X.509 certificate file (PEM, DER, PKCS#7 or Base-64)")


class _TemporaryPem:
    def __init__(self, text):
        self.text = text

    def __enter__(self):
        handle, name = tempfile.mkstemp(prefix="deploy-cert-", suffix=".pem")
        with os.fdopen(handle, "w") as stream:
            stream.write(self.text)
        self.path = name
        return name

    def __exit__(self, *exc):
        os.unlink(self.path)


def certificate(pem):
    """一张证书的可核对事实：主体、签发者、有效期、SAN、用途扩展、公钥、指纹。"""
    with _TemporaryPem(pem) as path:
        text = openssl("x509", "-in", path, "-noout", "-subject", "-issuer", "-startdate", "-enddate",
                       "-fingerprint", "-sha256", "-nameopt", "RFC2253").stdout.decode()
        public_key = openssl("x509", "-in", path, "-pubkey", "-noout").stdout.decode()
        extensions = openssl("x509", "-in", path, "-noout", "-ext", "subjectAltName,extendedKeyUsage,keyUsage").stdout.decode()
    # OpenSSL 3.0 输出 “SHA256 Fingerprint=”，3.5 输出 “sha256 Fingerprint=”：键名不区分大小写。
    fields = {key.strip().lower(): value for key, value in (line.split("=", 1) for line in text.splitlines() if "=" in line)}
    try:
        not_before = datetime.datetime.strptime(fields["notbefore"], CERTIFICATE_FORMAT).replace(tzinfo=datetime.timezone.utc)
        not_after = datetime.datetime.strptime(fields["notafter"], CERTIFICATE_FORMAT).replace(tzinfo=datetime.timezone.utc)
    except (KeyError, ValueError) as exc:
        raise DeployError("certificate dates are not in the expected format") from exc
    return {"subject": fields["subject"], "issuer": fields["issuer"], "not_before": not_before, "not_after": not_after,
            "sans": re.findall(r"DNS:([^,\s]+)", extensions),
            "server_auth": "TLS Web Server Authentication" in extensions,
            "public_key": public_key, "fingerprint": fields["sha256 fingerprint"].replace(":", "").lower(),
            "self_signed": fields["subject"] == fields["issuer"]}


def generate_key(path, key_type):
    """在本机生成未加密私钥（0600）；私钥不出主机。"""
    algorithm, options = KEY_SIZES[key_type]
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.exists():
        path.unlink()
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.close(descriptor)
    openssl("genpkey", "-algorithm", algorithm, *options, "-out", path)
    return path


def public_key_of(key):
    return openssl("pkey", "-in", key, "-passin", "pass:", "-pubout").stdout.decode()


def request(hostname, key, subject, path):
    """生成带 DNS SAN 的 PKCS#10 CSR；私钥只在本机使用，CSR 可安全地交给任何 CA。"""
    openssl("req", "-new", "-sha256", "-key", key, "-subj", subject,
            "-addext", f"subjectAltName=DNS:{hostname}", "-out", path)
    return path


def subject_of(values, hostname):
    attributes = "".join(f"/{name}={values['ADCS_SUBJECT_' + name]}" for name in SUBJECT_ATTRIBUTES
                         if values.get("ADCS_SUBJECT_" + name, "").strip())
    return f"/CN={hostname}{attributes}"


def validate_adcs_settings(values):
    for name in ("ADCS_CA_CONFIG", "ADCS_SERVER_TEMPLATE"):
        require(values.get(name, "").strip(), f"{name} is required in the answers")
    key_type = values.get("ADCS_KEY_TYPE", "rsa-2048").strip().lower()
    require(key_type in KEY_SIZES, "ADCS_KEY_TYPE must be one of " + ", ".join(KEY_SIZES))
    for name in SUBJECT_ATTRIBUTES:
        value = values.get("ADCS_SUBJECT_" + name, "")
        # 与应答文件的禁用字符保持一致：不能有引号、美元符、反引号。
        require(not value or re.fullmatch(r"[A-Za-z0-9 .()+,\-:&=@#]{1,64}", value),
                f"ADCS_SUBJECT_{name} contains characters that are not allowed in a certificate subject")
    return key_type


def check_server_certificate(pem, hostname, key, ca_file, min_days):
    """CA 签发的服务端证书必须同时满足：私钥匹配、SAN 含主机名、用途为服务端认证、在有效期内、链可验证。"""
    facts = certificate(pem)
    require(facts["public_key"] == public_key_of(key),
            f"{hostname}: the returned certificate does not match the private key generated on this host")
    require(hostname.lower() in {san.lower() for san in facts["sans"]},
            f"{hostname}: the certificate has no subjectAltName for this name "
            "(the AD CS template must allow 'Supply in the request' for SAN)")
    require(facts["server_auth"], f"{hostname}: the certificate is not issued for TLS server authentication")
    now = datetime.datetime.now(datetime.timezone.utc)
    require(facts["not_before"] <= now, f"{hostname}: the certificate is not valid yet (starts {facts['not_before']:%Y-%m-%d})")
    remaining = (facts["not_after"] - now).days
    require(remaining >= min_days, f"{hostname}: only {remaining} days of validity remain (minimum {min_days})")
    verified = openssl("verify", "-purpose", "sslserver", "-verify_hostname", hostname,
                       *(["-CAfile", str(ca_file)] if ca_file else []), "-show_chain", "/dev/stdin",
                       data=pem.encode(), check=False)
    require(verified.returncode == 0 and b": OK" in verified.stdout,
            f"{hostname}: the certificate chain is not trusted by the provided enterprise CA bundle:\n"
            + (verified.stderr.decode().strip().splitlines() or ["no details"])[-1])
    return facts


def full_chain(leaf, returned, ca_file):
    """交给 TLS 客户端的证书文件：叶子在前，其后是中间 CA（不含根），按指纹去重。

    中间 CA 可能随证书一起返回（PKCS#7），也可能只在企业 CA 信任包里；两处都找。
    """
    ordered, seen = [leaf], {certificate(leaf)["fingerprint"]}
    sources = [block for block in returned if block != leaf]
    if ca_file:
        sources += read_certificates(ca_file)
    for block in sources:
        facts = certificate(block)
        if facts["self_signed"] or facts["fingerprint"] in seen:
            continue
        seen.add(facts["fingerprint"])
        ordered.append(block)
    return "".join(ordered)


def leaf_matching(certificate_file, key):
    """在返回的证书文件里找出与本地私钥匹配的那一张。"""
    expected_key = public_key_of(key)
    leaf = next((block for block in read_certificates(certificate_file) if certificate(block)["public_key"] == expected_key), None)
    require(leaf, f"none of the certificates in {Path(certificate_file).name} matches the private key generated on this host")
    return leaf, read_certificates(certificate_file)


def days_left(peer_certificate):
    expiry = datetime.datetime.strptime(peer_certificate["notAfter"], CERTIFICATE_FORMAT).replace(tzinfo=datetime.timezone.utc)
    return (expiry - datetime.datetime.now(datetime.timezone.utc)).days


# ---------------------------------------------------------------------------
# 向 AD CS 申请证书（私钥在本机生成，只有 CSR 交给 CA）
# ---------------------------------------------------------------------------

SUBMIT_BATCH = """@echo off
REM Certificate submission to AD CS. Generated by the deployment kit.
REM Run this file on a Windows host that can reach the issuing CA, from this folder.
setlocal
set "CA={ca}"
set "TEMPLATE={template}"
if not exist inbox mkdir inbox
for %%R in ({roles}) do (
  echo.
  echo === %%R ===
  certreq -submit -config "%CA%" -attrib "CertificateTemplate:%TEMPLATE%" "%%R.req" "inbox\\%%R.cer"
  if errorlevel 1 (
    echo [!] %%R was not issued immediately. If the CA requires approval, note the Request Id
    echo     shown above and collect the certificate later with:
    echo         certreq -retrieve -config "%CA%" ^<RequestId^> "inbox\\%%R.cer"
  )
)
echo.
echo Done. Copy the whole inbox folder back to the deployment host.
endlocal
"""

ADCS_GUIDE = """# 向 AD CS 申请证书

本目录由部署工具生成。私钥留在部署主机上，这里只有 CSR。

## 需要签发的证书

| 角色 | 主体与 SAN（DNS） | CSR 文件 |
|---|---|---|
{roles}

密钥类型：{key_type}。

## 模板要求

`{template}` 必须满足：

- 用途包含 **服务器身份验证**（Server Authentication）。
- 主体和 SAN 都允许 **在请求中提供**（Supply in the request）。只勾选其中一项会导致证书缺少主机名。
- 不需要导出私钥。
- 主体中的 CN 与 SAN 必须原样保留；CA 不得改写。

如果组织没有这样的模板，请 PKI 管理员从“Web 服务器”模板复制一份并启用上述选项。

## 提交方式

1. 加域的 Windows 主机：把整个 `outbox` 目录拷过去，核对 `submit.cmd` 顶部的 `CA` 与模板名，双击运行。
   CA 地址：`{ca}`。
2. 由 PKI 团队代为提交：把 `.req` 文件和上表交给他们即可，CSR 是标准 PKCS#10。

CA 要求审批时，`certreq -submit` 会给出请求编号。审批通过后取回：

    certreq -retrieve -config "{ca}" <RequestId> inbox\\<role>.cer

## 取回后

把签发的证书放到一个目录，按角色命名：{names}（也接受 `.crt`、`.pem`、`.p7b`）。
然后在部署主机执行：

    <command> certs import --inbox <该目录>

导入时会逐张校验：与本地私钥匹配、SAN 包含主机名、用途为服务端认证、剩余有效期不少于设定值、
证书链能被企业 CA 信任包验证。

## 企业 CA 信任包

{trusted_ca_note}

导出示例（在 CA 上以管理员执行，每级 CA 各一次，再转成 PEM）：

    certutil -ca.cert <CA计算机名>\\<CA名> ca.cer
    openssl x509 -inform DER -in ca.cer -out ca.pem
"""


def adcs_request(outbox, keystore, entries, values, command, trusted_ca_note):
    """生成每个角色（role, hostname）的私钥与 CSR，以及提交脚本与说明；返回清单。"""
    key_type = validate_adcs_settings(values)
    outbox, keystore = Path(outbox), Path(keystore)
    outbox.mkdir(parents=True, exist_ok=True, mode=0o700)
    keystore.mkdir(parents=True, exist_ok=True, mode=0o700)
    regenerate = values.get("REGENERATE_KEYS") == "1"
    manifest = []
    for role, hostname in entries:
        key = keystore / f"{role}.key"
        if key.exists() and regenerate:
            key.unlink()
        if not key.exists():
            generate_key(key, key_type)
            log(f"{role}: new private key {key.name} ({key_type})")
        csr = outbox / f"{role}.req"
        request(hostname, key, subject_of(values, hostname), csr)
        manifest.append({"role": role, "hostname": hostname, "csr": csr.name})
    (outbox / "requests.json").write_text(json.dumps(manifest, indent=2) + "\n")
    roles = [entry[0] for entry in entries]
    (outbox / "submit.cmd").write_bytes(SUBMIT_BATCH.format(
        ca=values["ADCS_CA_CONFIG"], template=values["ADCS_SERVER_TEMPLATE"], roles=" ".join(roles)).replace("\n", "\r\n").encode())
    (outbox / "README-ADCS.md").write_text(ADCS_GUIDE.format(
        ca=values["ADCS_CA_CONFIG"], template=values["ADCS_SERVER_TEMPLATE"], key_type=key_type,
        roles="\n".join(f"| {role} | `{hostname}` | `{role}.req` |" for role, hostname in entries),
        names="、".join(f"`{role}.cer`" for role in roles), command=command, trusted_ca_note=trusted_ca_note))
    log(f"CSR bundle ready: {outbox}")
    for item in manifest:
        log(f"  {item['role']:<10} {item['hostname']}")
    log("next: submit the CSRs to AD CS (see README-ADCS.md), put the issued files in an inbox folder named "
        "<role>.cer/.crt/.pem/.p7b, then run: certs import --inbox <folder>")
    return manifest


def adcs_import(inbox, keystore, entries, ca_file, min_days):
    """校验 CA 签发的证书；返回 {role: (证书链 PEM, 私钥路径, 事实)}，尚未写入任何目录。"""
    inbox = Path(inbox)
    require(inbox.is_absolute() and inbox.is_dir(), "--inbox must be an existing absolute directory")
    staged = {}
    for role, hostname in entries:
        key = Path(keystore) / f"{role}.key"
        require(key.is_file(), f"{role}: private key is missing; run 'certs request' first")
        candidates = [inbox / f"{role}{extension}" for extension in (".cer", ".crt", ".pem", ".p7b", ".p7c", ".CER", ".CRT", ".PEM")]
        found = next((path for path in candidates if path.is_file()), None)
        require(found, f"{role}: no certificate file found in {inbox} (expected {role}.cer, .crt, .pem or .p7b)")
        leaf, returned = leaf_matching(found, key)
        facts = check_server_certificate(leaf, hostname, key, ca_file, min_days)
        staged[role] = (full_chain(leaf, returned, ca_file), key, facts)
        log(f"{role}: {facts['subject']} valid until {facts['not_after']:%Y-%m-%d}")
    return staged


def install_server_certificate(directory, pem, key):
    """写入 <directory>/server.pem（0644）与 server-key.pem（0600，私钥的副本）。"""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True, mode=0o755)
    existing = directory / "server.pem"
    require(not existing.exists() or existing.read_text() == pem,
            f"a different certificate is already installed in {directory}; use the kit's renew command to replace it")
    (directory / "server.pem").write_text(pem)
    (directory / "server.pem").chmod(0o644)
    copy_private(key, directory / "server-key.pem")


# ---------------------------------------------------------------------------
# HTTPS
# ---------------------------------------------------------------------------

def https_request(host, port, hostname, path, ca_file, method="GET", headers=None, body=None):
    """一次经 TLS 的请求：返回 (状态码, 响应头小写键, 正文, 对端证书)。连接到 host:port，按 hostname 校验证书。"""
    context = ssl.create_default_context(cafile=str(ca_file) if ca_file else None)
    request_headers = {"Host": hostname if port == 443 else f"{hostname}:{port}",
                       "User-Agent": "sfss-deploy", "Connection": "close"}
    request_headers.update(headers or {})
    if body is not None:
        request_headers["Content-Length"] = str(len(body))
    lines = [f"{method} {path} HTTP/1.1"] + [f"{key}: {value}" for key, value in request_headers.items()]
    with socket.create_connection((host, port), timeout=30) as raw:
        with context.wrap_socket(raw, server_hostname=hostname) as stream:
            stream.sendall(("\r\n".join(lines) + "\r\n\r\n").encode() + (body or b""))
            response = HTTPResponse(stream)
            response.begin()
            return response.status, {key.lower(): value for key, value in response.getheaders()}, response.read(), stream.getpeercert()


def port_in_use(address, port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(2)
        return probe.connect_ex((address, port)) == 0


def report(findings):
    """打印体检汇总；存在 FAIL 时返回 True。"""
    print("     " + "   ".join(f"{level}: {sum(1 for found, _ in findings if found == level)}" for level in ("FAIL", "WARN", "PASS")), flush=True)
    return any(found == "FAIL" for found, _ in findings)


def host_audit(values, paths, ports, hostnames, bind, minimum_free):
    """只读体检，返回 [(PASS/WARN/FAIL, 说明)]。不修改任何东西。"""
    findings = []

    def record(level, message):
        findings.append((level, message))
        print(f"{level}: {message}", flush=True)

    step("操作系统与工具")
    release = os_release()
    os_name = release.get("ID", "") or "unknown"
    record("PASS" if os_name == "ubuntu" else "WARN",
           f"os={os_name} {release.get('VERSION_ID', '')} (reference target: Ubuntu 24.04)")
    version = sys.version_info
    record("PASS" if version >= (3, 9) else "FAIL", f"python3 {version.major}.{version.minor}.{version.micro}")
    openssl_version = openssl("version").stdout.decode().split()[1] if shutil.which("openssl") else "missing"
    record("PASS" if shutil.which("openssl") else "FAIL", f"openssl {openssl_version}")
    if os.geteuid() != 0:
        record("WARN", "not running as root: bootstrap needs root; the other commands need read access to the answers and to Docker")
    step("Docker")
    if shutil.which("docker"):
        try:
            server = sh(["docker", "version", "--format", "{{.Server.Version}}"], check=False)
            record("PASS" if server.returncode == 0 else "FAIL",
                   f"Docker Engine {server.stdout.decode().strip() or 'unreachable'} "
                   + ("reachable" if server.returncode == 0 else "not reachable: run bootstrap or check the docker service"))
            version = compose_plugin_version()
            record("PASS" if compose_plugin_supported(version) else "FAIL",
                   f"Docker Compose {version or 'missing'} (plugin v2 or newer required)")
        except OSError as exc:
            record("FAIL", f"cannot execute Docker: {exc}")
    else:
        record("FAIL", "Docker is not installed: run 'bootstrap'")
    step("目录与容量")
    for label, path in paths:
        record("PASS", f"{label} directory {path} {'exists' if path.exists() else 'will be created by bootstrap'}")
    if paths:
        anchor = paths[0][1]  # state/data filesystem, including a separately mounted data disk
        while not anchor.exists() and anchor != anchor.parent:
            anchor = anchor.parent
        usage = shutil.disk_usage(anchor)
        record("PASS" if usage.free >= minimum_free else "FAIL",
               f"free space {usage.free / 2**30:.0f} GiB next to {anchor} (minimum {minimum_free / 2**30:.0f} GiB)")
    step("时间同步")
    synchronized = sh(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], check=False)
    if synchronized.returncode == 0 and synchronized.stdout.decode().strip() == "yes":
        record("PASS", "system clock is synchronized (TLS and OpenID Connect require correct time)")
    else:
        record("WARN", "could not confirm clock synchronization; verify NTP before deploying")
    step("发布端口")
    for label, port in ports:
        busy = port_in_use(bind, port)
        record("PASS" if not busy else "WARN", f"port {port} ({label}) {'already answers' if busy else 'is free'}"
               + (" (this deployment if it is already running)" if busy else ""))
    step("DNS")
    for label, hostname in hostnames:
        try:
            resolved = sorted({item[4][0] for item in socket.getaddrinfo(hostname, None)})
        except socket.gaierror:
            resolved = []
        if not resolved:
            record("WARN", f"{hostname} does not resolve on this host (DNS may be managed centrally)")
        elif set(resolved) != {bind}:
            record("WARN", f"{hostname} resolves to {', '.join(resolved)} instead of {bind}")
        else:
            record("PASS", f"{hostname} resolves to {bind}")
    return findings

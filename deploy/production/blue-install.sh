#!/usr/bin/env bash
# SFSS 蓝区生产安装脚本 —— 每台蓝区主机只部署一个单用途系统（inbound 或 outbound）。
#
# 用法（root，在对应蓝区 VM 上）:
#   ./blue-install.sh inbound  --answers /root/sfss-answers.env
#   ./blue-install.sh outbound --answers /root/sfss-answers.env
# 选项:
#   --answers FILE   应答文件（见 answers.example.env），必填
#   --repo DIR       仓库/制品目录（默认脚本上两级；需 dist/sfss-*.whl）
#   --no-start       只安装不执行 initialize/预检/启动（手工按说明执行）
#   --force-env      覆盖已存在的 /etc/sfss/sfss-<sys>.env
#
# 前置（缺一不可，见 deploy/CERTS.md 与 deploy/production/README.md）:
#   /etc/sfss/tls/blue-fullchain.pem + blue-key.pem        蓝区服务端证书
#   /etc/sfss/tls/zone-gateway-ca.pem + .crl.pem           网关 CA 与 CRL
#   nginx、Python 3.12+、本机 clamd(127.0.0.1:3310)、HTTPS Keycloak 可达
set -euo pipefail

MODE=""
ANSWERS=""
REPO_DIR=""
NO_START=0
FORCE_ENV=0

usage() { sed -n '2,16p' "$0"; exit 1; }
[[ $# -ge 1 ]] || usage
MODE="$1"; shift
case "$MODE" in inbound|outbound) ;; *) usage ;; esac
while [[ $# -gt 0 ]]; do
    case "$1" in
        --answers) ANSWERS="$2"; shift 2 ;;
        --repo) REPO_DIR="$2"; shift 2 ;;
        --no-start) NO_START=1; shift ;;
        --force-env) FORCE_ENV=1; shift ;;
        *) usage ;;
    esac
done
[[ -n "$ANSWERS" ]] || usage
REPO_DIR="${REPO_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"

SFSS_USER=sfss
SFSS_HOME=/opt/sfss
DATA_DIR=/srv/sfss-$MODE
TLS_DIR=/etc/sfss/tls
PKI_DIR=/etc/sfss/pki
RULES_DIR=/etc/sfss/rules
SECRETS_DIR=/etc/sfss/secrets
ENV_FILE=/etc/sfss/sfss-$MODE.env
UNIT=sfss-$MODE.service

log()  { echo "[blue-install] $*"; }
die()  { echo "[blue-install] 错误: $*" >&2; exit 1; }

# ---------------------------------------------------------------- 0. 前置检查
[[ $EUID -eq 0 ]] || die "请以 root 运行"
[[ -f "$ANSWERS" ]] || die "应答文件不存在: $ANSWERS"
chmod 0600 "$ANSWERS"
# shellcheck disable=SC1090
source "$ANSWERS"

command -v nginx >/dev/null || die "未安装 nginx"
[[ -f "$REPO_DIR/requirements-production.txt" ]] || die "缺少 $REPO_DIR/requirements-production.txt"
ls "$REPO_DIR"/dist/sfss-*.whl >/dev/null 2>&1 || die \
  "缺少 $REPO_DIR/dist/sfss-*.whl。请先在受控构建机上执行:
     python3 -m pip wheel --no-deps -w dist .
  并将 wheel 与 requirements-production.txt 一并传入本机（构建机不得直连 PyPI）"

for var in SFSS_RELEASE_ID SFSS_SSO_ISSUER_URL SFSS_SSO_CLIENT_ID SFSS_SSO_REDIRECT_URIS \
           SFSS_SSO_CLIENT_SECRET_FILE SFSS_BOOTSTRAP_ADMINS SFSS_ADMIN_SOURCE_CIDRS; do
    val="${!var:-}"
    [[ -n "$val" && "$val" != CHANGE-ME ]] || die "应答文件缺少 $var"
done
[[ "$SFSS_SSO_ISSUER_URL" =~ ^https://[a-zA-Z0-9._:/-]+$ ]] || die "Keycloak issuer 必须为 HTTPS URL"
[[ "$SFSS_SSO_CLIENT_ID" =~ ^[a-zA-Z0-9._-]+$ ]] || die "无效的 OIDC 客户端 ID"
[[ "$SFSS_SSO_REDIRECT_URIS" =~ ^https://[a-zA-Z0-9._:/-]+(,https://[a-zA-Z0-9._:/-]+)*$ ]] ||
    die "OIDC 回调必须为逗号分隔的 HTTPS URL（不带空格）"
[[ "$SFSS_SSO_CLIENT_SECRET_FILE" == /* && -f "$SFSS_SSO_CLIENT_SECRET_FILE" &&
   ! -L "$SFSS_SSO_CLIENT_SECRET_FILE" && -s "$SFSS_SSO_CLIENT_SECRET_FILE" ]] ||
    die "OIDC 客户端密钥必须是非空的普通文件（绝对路径，禁止符号链接）"
[[ "$(stat -c '%u:%a' "$SFSS_SSO_CLIENT_SECRET_FILE")" =~ ^0:(400|600)$ ]] ||
    die "OIDC 客户端密钥源文件须为 root 所有、权限 0400 或 0600"

# Python 3.12+（生产强制）
PYBIN=""
for candidate in python3.13 python3.12 python3; do
    command -v "$candidate" >/dev/null || continue
    if "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3,12) else 1)'; then
        PYBIN="$candidate"; break
    fi
done
[[ -n "$PYBIN" ]] || die "未找到 Python 3.12+（生产最低要求 3.12）"
PYVER_FULL="$($PYBIN -c 'import platform;print(platform.python_version())')"
log "使用 Python: $PYBIN ($PYVER_FULL)"

# nginx worker 用户（套接字组授权目标）
NGINX_USER="$(ps -eo user,comm | awk '($2=="nginx"||$2=="nginx:") && $1!="root" {print $1; exit}')"
NGINX_USER="${NGINX_USER:-$(awk '/^user /{gsub(";","");print $2}' /etc/nginx/nginx.conf 2>/dev/null | head -1)}"
NGINX_USER="${NGINX_USER:-www-data}"
log "nginx worker 用户: $NGINX_USER"

# 证书（生产强制，见 deploy/CERTS.md）
mkdir -p "$TLS_DIR"
for f in blue-fullchain.pem blue-key.pem zone-gateway-ca.pem zone-gateway-ca.crl.pem; do
    [[ -f "$TLS_DIR/$f" ]] || die "缺少 $TLS_DIR/$f（清单见 deploy/CERTS.md）"
done
chmod 0600 "$TLS_DIR/blue-key.pem"

# ClamAV（本机 clamd；预检会再做健康探测）
if ! python3 - <<'PY' 2>/dev/null
import socket
with socket.create_connection(("127.0.0.1", 3310), timeout=3) as s:
    s.sendall(b"zPING\0"); assert b"PONG" in s.recv(32)
PY
then
    log "警告: 127.0.0.1:3310 未探测到 clamd PONG —— 预检会失败。
      请安装 ClamAV 1.4.5/1.5.3+，并从 deploy/clamav/clamd.conf.example 生成本机配置（仅绑定 loopback）。"
fi

# ---------------------------------------------------------------- 1. 账号与目录
id "$SFSS_USER" >/dev/null 2>&1 || useradd --system --home-dir "$SFSS_HOME" --shell /usr/sbin/nologin "$SFSS_USER"
mkdir -p "$SFSS_HOME" "$DATA_DIR" "$PKI_DIR" "$RULES_DIR" "$SECRETS_DIR"
chown "$SFSS_USER:$SFSS_USER" "$DATA_DIR"; chmod 0700 "$DATA_DIR"
chown root:root "$SECRETS_DIR"; chmod 0750 "$SECRETS_DIR"; chgrp "$SFSS_USER" "$SECRETS_DIR"
log "账号与目录就绪（数据目录 $DATA_DIR 保持 0700，仅 $SFSS_USER 可访问）"

# ---------------------------------------------------------------- 2. Python 环境
if [[ ! -x "$SFSS_HOME/venv/bin/python" ]]; then
    "$PYBIN" -m venv "$SFSS_HOME/venv"
    "$SFSS_HOME/venv/bin/pip" install --upgrade pip -q
fi
"$SFSS_HOME/venv/bin/python" -c 'import sfss' 2>/dev/null || {
    log "安装依赖（哈希锁定的 requirements-production.txt）与 SFSS wheel…"
    "$SFSS_HOME/venv/bin/pip" install -r "$REPO_DIR/requirements-production.txt"
    "$SFSS_HOME/venv/bin/pip" install --no-deps "$REPO_DIR"/dist/sfss-*.whl
}
# Keep executable code root-owned; the service only writes to DATA_DIR.
chown -R root:root "$SFSS_HOME"

# YARA（可选双扫描器）
SCANNERS="clamav"
YARA_SHA_LINE=""
if [[ -n "${SFSS_YARA_RULES:-}" ]]; then
    [[ -f "$SFSS_YARA_RULES" ]] || die "SFSS_YARA_RULES 不存在: $SFSS_YARA_RULES"
    command -v yara >/dev/null || die "已配置 YARA 但未安装 yara CLI（使用发行版审查过的软件包）"
    install -m 0644 "$SFSS_YARA_RULES" "$RULES_DIR/production.yar"
    SCANNERS="clamav,yara"
    YARA_SHA="$(sha256sum "$RULES_DIR/production.yar" | cut -d' ' -f1)"
    YARA_SHA_LINE="SFSS_YARA_RULES_SHA256=$YARA_SHA"
    log "YARA 规则包就绪（sha256=$YARA_SHA）"
else
    log "未配置 YARA —— 本系统仅启用 clamav（如需双扫描器见应答文件说明）"
fi

# ---------------------------------------------------------------- 3. 信任工件与秘密
OIDC_SECRET="$SECRETS_DIR/sso-client-secret-$MODE"
if [[ -e "$OIDC_SECRET" || -L "$OIDC_SECRET" ]]; then
    [[ -f "$OIDC_SECRET" && ! -L "$OIDC_SECRET" ]] &&
        cmp -s "$SFSS_SSO_CLIENT_SECRET_FILE" "$OIDC_SECRET" ||
        die "已有 OIDC 密钥与应答不符；请通过停机变更流程轮换"
else
    install -o "$SFSS_USER" -g "$SFSS_USER" -m 0400 "$SFSS_SSO_CLIENT_SECRET_FILE" "$OIDC_SECRET"
fi

gen_secret() { # $1 文件名
    local file="$SECRETS_DIR/$1"
    if [[ ! -f "$file" ]]; then
        umask 077; openssl rand -base64 32 > "$file"; umask 022
    fi
    chown "$SFSS_USER:$SFSS_USER" "$file"; chmod 0600 "$file"
}
gen_secret manifest-hmac
APPROVAL_LINES=""
if [[ "$MODE" == "outbound" ]]; then
    [[ "${SFSS_APPROVAL_RELAY_URL:-}" == https://* ]] || die "outbound 要求 HTTPS 审批中继 URL"
    for var in SFSS_APPROVAL_RELAY_CA_FILE \
               SFSS_APPROVAL_RELAY_CLIENT_CERT SFSS_APPROVAL_RELAY_CLIENT_KEY; do
        val="${!var:-}"
        [[ -n "$val" ]] || die "outbound 系统应答文件缺少 $var"
        [[ -f "$val" ]] || die "$var 指向的文件不存在: $val"
    done
    gen_secret approval-submit-hmac
    gen_secret approval-callback-hmac
    install -m 0644 "$SFSS_APPROVAL_RELAY_CA_FILE" "$PKI_DIR/approval-relay-ca.pem"
    install -o "$SFSS_USER" -g "$SFSS_USER" -m 0600 \
        "$SFSS_APPROVAL_RELAY_CLIENT_KEY" "$PKI_DIR/approval-relay-client-key.pem"
    install -m 0644 "$SFSS_APPROVAL_RELAY_CLIENT_CERT" "$PKI_DIR/approval-relay-client.pem"
    RELAY_CA_SHA="$(sha256sum "$PKI_DIR/approval-relay-ca.pem" | cut -d' ' -f1)"
    RELAY_CERT_SHA="$(sha256sum "$PKI_DIR/approval-relay-client.pem" | cut -d' ' -f1)"
    APPROVAL_LINES="SFSS_APPROVAL_RELAY_URL=$SFSS_APPROVAL_RELAY_URL
SFSS_APPROVAL_RELAY_CA_FILE=$PKI_DIR/approval-relay-ca.pem
SFSS_APPROVAL_RELAY_CLIENT_CERT=$PKI_DIR/approval-relay-client.pem
SFSS_APPROVAL_RELAY_CLIENT_KEY=$PKI_DIR/approval-relay-client-key.pem
SFSS_APPROVAL_RELAY_CA_SHA256=$RELAY_CA_SHA
SFSS_APPROVAL_RELAY_CLIENT_CERT_SHA256=$RELAY_CERT_SHA
SFSS_APPROVAL_RELAY_SUBMIT_HMAC_KEY_FILE=$SECRETS_DIR/approval-submit-hmac
SFSS_APPROVAL_RELAY_CALLBACK_HMAC_KEY_FILE=$SECRETS_DIR/approval-callback-hmac"
fi
log "信任工件与 HMAC 秘密就绪（秘密文件 0600、属主 $SFSS_USER）"

# ---------------------------------------------------------------- 4. 环境文件
if [[ -f "$ENV_FILE" && $FORCE_ENV -eq 0 ]]; then
    grep -qx 'SFSS_AUTH_BACKEND=oidc' "$ENV_FILE" || die "现有环境文件不是 OIDC 配置；请按升级流程迁移"
    log "$ENV_FILE 已存在，保留（如需重新生成加 --force-env）"
else
    sed \
        -e "s#^SFSS_RELEASE_ID=.*#SFSS_RELEASE_ID=$SFSS_RELEASE_ID#" \
        -e "s#^SFSS_EXPECTED_PYTHON_VERSION=.*#SFSS_EXPECTED_PYTHON_VERSION=$PYVER_FULL#" \
        -e "s#^SFSS_SSO_ISSUER_URL=.*#SFSS_SSO_ISSUER_URL=$SFSS_SSO_ISSUER_URL#" \
        -e "s#^SFSS_SSO_CLIENT_ID=.*#SFSS_SSO_CLIENT_ID=$SFSS_SSO_CLIENT_ID#" \
        -e "s#^SFSS_SSO_REDIRECT_URIS=.*#SFSS_SSO_REDIRECT_URIS=$SFSS_SSO_REDIRECT_URIS#" \
        -e "s#^SFSS_SSO_CLIENT_SECRET_FILE=.*#SFSS_SSO_CLIENT_SECRET_FILE=$SECRETS_DIR/sso-client-secret-$MODE#" \
        -e "s#^SFSS_BOOTSTRAP_ADMINS=.*#SFSS_BOOTSTRAP_ADMINS=$SFSS_BOOTSTRAP_ADMINS#" \
        -e "s#^SFSS_ADMIN_SOURCE_CIDRS=.*#SFSS_ADMIN_SOURCE_CIDRS=$SFSS_ADMIN_SOURCE_CIDRS#" \
        -e "s#^SFSS_MANIFEST_HMAC_KEY_FILE=.*#SFSS_MANIFEST_HMAC_KEY_FILE=$SECRETS_DIR/manifest-hmac#" \
        -e "s#^SFSS_SCANNERS=.*#SFSS_SCANNERS=$SCANNERS#" \
        -e "s#^SFSS_YARA_RULES=.*#SFSS_YARA_RULES=$RULES_DIR/production.yar#" \
        "$REPO_DIR/deploy/sfss-$MODE.env.example" > "$ENV_FILE"
    # YARA 哈希行（未启用 YARA 时删除该配置）
    if [[ -n "$YARA_SHA_LINE" ]]; then
        sed -i "s#^SFSS_YARA_RULES_SHA256=.*#$YARA_SHA_LINE#" "$ENV_FILE"
    else
        sed -i -e '/^SFSS_YARA_RULES=/d' -e '/^SFSS_YARA_RULES_SHA256=/d' \
               -e '/# SHA-256 of the reviewed immutable/,/# change control; startup/d' "$ENV_FILE"
    fi
    # outbound 专属：审批中继配置整体重写
    if [[ "$MODE" == "outbound" ]]; then
        python3 - "$ENV_FILE" "$APPROVAL_LINES" <<'PY'
import sys
path, block = sys.argv[1], sys.argv[2].strip().splitlines()
lines = open(path).read().splitlines()
drop = {"SFSS_APPROVAL_RELAY_URL", "SFSS_APPROVAL_RELAY_CA_FILE",
        "SFSS_APPROVAL_RELAY_CLIENT_CERT", "SFSS_APPROVAL_RELAY_CLIENT_KEY",
        "SFSS_APPROVAL_RELAY_CA_SHA256", "SFSS_APPROVAL_RELAY_CLIENT_CERT_SHA256",
        "SFSS_APPROVAL_RELAY_SUBMIT_HMAC_KEY_FILE", "SFSS_APPROVAL_RELAY_CALLBACK_HMAC_KEY_FILE"}
kept = [l for l in lines if l.split("=")[0] not in drop]
open(path, "w").write("\n".join(kept + block) + "\n")
PY
    fi
    chmod 0600 "$ENV_FILE"
    log "已生成 $ENV_FILE（0600；SFSS_EXPECTED_CONFIG_SHA256 待初始化后回填）"
fi

# ---------------------------------------------------------------- 5. systemd 与 nginx
install -m 0644 "$REPO_DIR/deploy/systemd/$UNIT" "/etc/systemd/system/$UNIT"
systemctl daemon-reload
log "systemd 单元已安装: $UNIT（未启动）"

usermod -aG "$SFSS_USER" "$NGINX_USER" 2>/dev/null || true
log "已将 $NGINX_USER 加入 $SFSS_USER 组（可遍历运行目录并连接套接字；重启 nginx 后生效）"

mkdir -p /etc/nginx/sfss
install -m 0644 "$REPO_DIR/deploy/nginx/blue-core-$MODE.conf" /etc/nginx/sfss/blue-core.conf
if ! grep -q "include /etc/nginx/sfss" /etc/nginx/nginx.conf; then
    sed -i '0,/^http {/s//http {\n    include \/etc\/nginx\/sfss\/*.conf;/' /etc/nginx/nginx.conf
fi
nginx -t 2>&1 | log
log "nginx 配置就绪（blue-core: 8443 mTLS → /run/sfss-$MODE/sfss.sock）"

# ---------------------------------------------------------------- 6. 初始化/指纹/预检/启动
if [[ $NO_START -eq 1 ]]; then
    cat <<EOF

[blue-install] --no-start：安装完成。请按 deploy/production/README.md 第 6 节手工执行：
  set -a; . $ENV_FILE; set +a
  runuser -u $SFSS_USER -- /opt/sfss/venv/bin/sfss-admin initialize      --data-dir $DATA_DIR
  runuser -u $SFSS_USER -- /opt/sfss/venv/bin/sfss-admin config-fingerprint --data-dir $DATA_DIR
  # 将输出的 sha256 写入 $ENV_FILE 的 SFSS_EXPECTED_CONFIG_SHA256，然后：
  /opt/sfss/venv/bin/sfss-admin preflight
  systemctl enable --now $UNIT && systemctl restart nginx
EOF
    exit 0
fi

ADMIN="$SFSS_HOME/venv/bin/sfss-admin"
# shellcheck disable=SC1090
set -a; source "$ENV_FILE"; set +a

log "初始化数据库（拒绝已存在的数据库）…"
runuser -u "$SFSS_USER" -- "$ADMIN" initialize --data-dir "$DATA_DIR" | log

log "计算配置指纹…"
FP_JSON="$(runuser -u "$SFSS_USER" -- "$ADMIN" config-fingerprint --data-dir "$DATA_DIR")"
FINGERPRINT="$(echo "$FP_JSON" | python3 -c 'import json,sys;print(json.load(sys.stdin)["sha256"])')"
[[ "$FINGERPRINT" =~ ^[0-9a-f]{64}$ ]] || die "指纹解析失败: $FP_JSON"
sed -i "s#^SFSS_EXPECTED_CONFIG_SHA256=.*#SFSS_EXPECTED_CONFIG_SHA256=$FINGERPRINT#" "$ENV_FILE"
log "SFSS_EXPECTED_CONFIG_SHA256=$FINGERPRINT 已回填"

# shellcheck disable=SC1090
set -a; source "$ENV_FILE"; set +a
PREFLIGHT_OUT="/root/sfss-$MODE-preflight-$(date +%F-%H%M%S).json"
if ! "$ADMIN" preflight > "$PREFLIGHT_OUT"; then
    cat "$PREFLIGHT_OUT"
    die "预检未通过（结果已存 $PREFLIGHT_OUT）。按提示修复后重跑: set -a; . $ENV_FILE; set +a; $ADMIN preflight"
fi
log "预检通过（$PREFLIGHT_OUT，请归档到发布证据）"

systemctl enable --now "$UNIT"
systemctl restart nginx
sleep 3
systemctl is-active --quiet "$UNIT" || { journalctl -u "$UNIT" -n 30 --no-pager; die "$UNIT 未运行"; }

BLUE_HOST="blue-$([[ $MODE == inbound ]] && echo in || echo out)-sfss.internal"
[[ -S "/run/sfss-$MODE/sfss.sock" ]] || die "套接字未创建: /run/sfss-$MODE/sfss.sock"
ss -ltn | grep -q ':8443 ' || die "nginx 未监听 8443"
ss -ltn | awk '$4 ~ /:8080$/ {found=1} END {exit found}' || die "检测到 8080 应用监听——生产禁止任何 TCP 应用监听"
log "部署完成: $UNIT 运行中；蓝核 $BLUE_HOST:8443 仅接受网关 mTLS，应用仅监听 Unix 套接字。"
cat <<EOF

后续必做（见 deploy/production/README.md 第 7-9 节）:
  1. 通过 Keycloak 验证企业账号登录；单独配置并验证平台管理员本地应急口令。
  2. 在对应绿/红/管理网关 VM 上运行 gateway-install.sh
  3. 执行验收测试（区域入口绑定、EICAR、防火墙绕过、备份演练）
EOF

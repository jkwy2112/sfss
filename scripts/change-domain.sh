#!/usr/bin/env bash
# 一键切换 SFSS 部署的域名/端口。
#
# 用法：
#   ./change-domain.sh <state_dir> <answers_env> <domain> <green_port> <red_port> <admin_port>
#
# 示例（当前 QA 环境）：
#   ./change-domain.sh \
#     ~/.local/state/sfss-production-qa/sfss-production-qa-y2h7rk0_ \
#     ~/.local/state/sfss-production-qa/sfss-production-qa-y2h7rk0_/answers.env \
#     sfss.cddk.cn 40385 41235 44179
#
# 执行内容：
#   1. 重签三个网关的 TLS 证书（SAN=新域名）
#   2. 更新 nginx 配置（server_name + 根路径跳转）
#   3. 更新 answers.env 中的 SFSS_SSO_REDIRECT_URIS
#   4. 更新 Keycloak realm 的 redirectUris（kcadm）
#   5. 重新封存配置指纹
#   6. 重建网关容器 + 重启核心
#   7. 输出新的 hosts 文件条目（需人工追加到 Windows hosts）
set -euo pipefail

# ── 参数 ──
STATE_DIR="${1:?用法: $0 <state_dir> <answers_env> <domain> <green_port> <red_port> <admin_port>}"
ANSWERS="${2:?缺少 answers_env}"
DOMAIN="${3:?缺少 domain}"
GREEN_PORT="${4:?缺少 green_port}"
RED_PORT="${5:?缺少 red_port}"
ADMIN_PORT="${6:?缺少 admin_port}"

GREEN_HOST="public.${DOMAIN}"
RED_HOST="ic.${DOMAIN}"
ADMIN_HOST="admin.${DOMAIN}"

CONFIG="$STATE_DIR/state/config"
TLS="$STATE_DIR/state/tls"
REALM="$CONFIG/keycloak-realm.json"

echo "=== SFSS 域名切换 ==="
echo "  绿区: $GREEN_HOST:$GREEN_PORT"
echo "  红区: $RED_HOST:$RED_PORT"
echo "  管理: $ADMIN_HOST:$ADMIN_PORT"
echo "  state: $STATE_DIR"
echo

# ── 检查前置条件 ──
EDGE_CA="$STATE_DIR/pki-work/edge-ca.pem"
EDGE_KEY="$STATE_DIR/pki-work/edge-key.pem"
for f in "$EDGE_CA" "$EDGE_KEY" "$REALM"; do
  [ -f "$f" ] || { echo "错误: 缺少 $f"; exit 1; }
done

PROJECT=$(grep -oP '(?<=COMPOSE_PROJECT_NAME=).*' "$CONFIG/compose.env" 2>/dev/null || echo "sfss-prod-qa")
COMPOSE_ENV="$CONFIG/compose.env"
COMPOSE_BASE="$(dirname "$(readlink -f "$0")")/deploy/docker-production-inbound/compose.yaml"
COMPOSE_OVERRIDE="$STATE_DIR/qa-compose.json"
DC=(docker compose --env-file "$COMPOSE_ENV" -p "$PROJECT" -f "$COMPOSE_BASE" -f "$COMPOSE_OVERRIDE")

# ── 停核心（离线操作）──
echo "[1/7] 停止核心…"
$DC stop core 2>/dev/null || true

# ── 重签 TLS 证书 ──
echo "[2/7] 重签 TLS 证书…"
W=$(mktemp -d)
declare -A ROLES=( [public]=green [ic]=red [admin]=admin )
declare -A PORTS=( [public]=$GREEN_PORT [ic]=$RED_PORT [admin]=$ADMIN_PORT )

for short in public ic admin; do
  domain="${short}.${DOMAIN}"
  role="${ROLES[$short]}"
  openssl genrsa -out "$W/$short.key" 2048 2>/dev/null
  openssl req -new -key "$W/$short.key" -subj "/CN=$domain/O=SFSS" -out "$W/$short.csr" 2>/dev/null
  printf "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:$domain" > "$W/$short.ext"
  openssl x509 -req -in "$W/$short.csr" -CA "$EDGE_CA" -CAkey "$EDGE_KEY" -CAcreateserial \
    -days 365 -sha256 -extfile "$W/$short.ext" -out "$W/$short.pem" 2>/dev/null
  echo "  ✓ $domain 证书已签发"
done

# 部署证书（经容器修正属主，目标目录宿主不可读）
for short in public ic admin; do
  role="${ROLES[$short]}"
  cp "$W/$short.pem" /tmp/cert-tmp.pem
  cp "$W/$short.key" /tmp/key-tmp.pem
  docker run --rm --user 0:0 --cap-drop ALL \
    --cap-add CHOWN --cap-add FOWNER --cap-add DAC_OVERRIDE \
    --mount "type=bind,src=$TLS/$role,dst=/tls" \
    -v /tmp/cert-tmp.pem:/new-cert:ro -v /tmp/key-tmp.pem:/new-key:ro \
    python:3.12.12-slim-bookworm python -c "
import os
cert = open('/new-cert','rb').read(); key = open('/new-key','rb').read()
for f in ('/tls/server.pem','/tls/server-key.pem'):
    try: os.unlink(f)
    except FileNotFoundError: pass
fd = os.open('/tls/server.pem', os.O_WRONLY|os.O_CREAT, 0o644)
os.write(fd, cert); os.fchown(fd, 10001, 10001); os.fchmod(fd, 0o444); os.close(fd)
fd = os.open('/tls/server-key.pem', os.O_WRONLY|os.O_CREAT, 0o600)
os.write(fd, key); os.fchown(fd, 10001, 10001); os.fchmod(fd, 0o400); os.close(fd)
"
  echo "  ✓ $role 证书已部署"
done

# ── 更新 nginx 配置 ──
echo "[3/7] 更新 nginx 配置…"
for role in green red admin; do
  f="$CONFIG/$role.conf"
  python3 -c "
import re, sys
p = '$f'; s = open(p).read()
# server_name 替换
s = re.sub(r'server_name [^;]+;', 'server_name $role-in.${DOMAIN};', s)
open(p, 'w').write(s)
"
done
echo "  ✓ nginx 配置已更新"

# ── 更新 answers.env ──
echo "[4/7] 更新 answers.env…"
python3 -c "
p = '$ANSWERS'; s = open(p).read()
uris = ','.join(f'https://{h}/v1/auth/sso/callback' for h in ('${GREEN_HOST}','${RED_HOST}','${ADMIN_HOST}'))
import re
s = re.sub(r'SFSS_SSO_REDIRECT_URIS=.*', f'SFSS_SSO_REDIRECT_URIS={uris}', s, flags=re.M)
open(p, 'w').write(s)
"
echo "  ✓ answers.env 已更新"

# ── 更新 Keycloak realm 回调 ──
echo "[5/7] 更新 Keycloak 回调 URL…"
python3 -c "
import json, pathlib
rp = pathlib.Path('$REALM')
realm = json.loads(rp.read_text())
uris = [
  'https://${GREEN_HOST}/v1/auth/sso/callback',
  'https://${GREEN_HOST}:${GREEN_PORT}/v1/auth/sso/callback',
  'https://${RED_HOST}/v1/auth/sso/callback',
  'https://${RED_HOST}:${RED_PORT}/v1/auth/sso/callback',
  'https://${ADMIN_HOST}/v1/auth/sso/callback',
  'https://${ADMIN_HOST}:${ADMIN_PORT}/v1/auth/sso/callback',
]
realm['clients'][0]['redirectUris'] = uris
rp.write_text(json.dumps(realm, indent=2) + '\n')
"
echo "  ✓ realm 回调已更新"

# ── 重封指纹 ──
echo "[6/7] 重封配置指纹 + 预检…"
PYTHONPATH="deploy/docker-production-inbound" python3 -c "
from pathlib import Path
from manage import Deployment
d = Deployment(Path('$ANSWERS'))
d.render(d.lock(core=True))
fp = d.fingerprint()
print('  ✓ 新指纹:', fp.get('sha256','')[:16] + '...')
pf = d.preflight()
assert pf.get('production_candidate'), 'preflight failed: ' + str(pf.get('failed_checks'))
print('  ✓ 预检通过')
"

# ── 重启全栈 ──
echo "[7/7] 重建网关 + 重启核心…"
$DC up -d --no-deps --force-recreate green red admin 2>&1 | grep -E 'Start|Recreate' | tail -3
$DC up -d --no-deps --force-recreate --wait --wait-timeout 120 core 2>&1 | tail -1
$DC up -d --no-deps keycloak 2>&1 | tail -1
rm -rf "$W"

echo
echo "=== 完成 ==="
echo
echo "新的访问地址："
echo "  绿区: https://${GREEN_HOST}:${GREEN_PORT}/"
echo "  红区: https://${RED_HOST}:${RED_PORT}/"
echo "  管理: https://${ADMIN_HOST}:${ADMIN_PORT}/"
echo
echo "请将以下内容追加到 Windows hosts 文件（C:\\Windows\\System32\\drivers\\etc\\hosts）："
echo "127.0.0.1 ${GREEN_HOST} ${RED_HOST} ${ADMIN_HOST} keycloak"
echo
echo "注意：TLS 证书有效期 365 天，到期后重跑本脚本即可续签。"

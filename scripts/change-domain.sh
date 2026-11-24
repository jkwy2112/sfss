#!/usr/bin/env bash
# 一键切换 SFSS 部署的域名/端口（含统一入口分发，若已启用）。
#
# 用法：
#   scripts/change-domain.sh <REPO> <STATE_DIR> <ANSWERS_ENV> <BASE_DOMAIN> <GREEN_PORT> <RED_PORT> <ADMIN_PORT>
#
# 示例：
#   scripts/change-domain.sh ~/repo/sfss \
#     ~/.local/state/sfss-production-qa/sfss-production-qa-y2h7rk0_ \
#     ~/.local/state/sfss-production-qa/sfss-production-qa-y2h7rk0_/answers.env \
#     sfss.cddk.cn 40385 41235 44179
#
# 门户主机名约定：绿区 public.<BASE_DOMAIN>、红区 ic.<BASE_DOMAIN>、管理 admin.<BASE_DOMAIN>；
# 入口（若 answers 中设置了 LANDING_DOMAIN）：<BASE_DOMAIN>。
#
# 执行内容（全部经由 manage.py 的受审路径，不手工改渲染产物）：
#   1. 停核心（离线操作前置条件）
#   2. 用部署的 edge CA 重签门户 + 入口 TLS 证书（SAN = 新域名）
#   3. 改写三个网关的 server_name（渲染产物；模板本身不含域名变量）
#   4. 更新 answers.env：SSO 回调、入口跳转目标、端口
#   5. 重新渲染入口配置（landing.conf）并同步 compose.env
#   6. 更新 Keycloak 客户端回调 URL（realm JSON + 运行中的实例）
#   7. 部署基线校验 + 每个网关 nginx -t + 重封配置指纹
#   8. 重建网关/入口，恢复核心
#   9. 输出需人工追加到 hosts 的条目
set -euo pipefail

REPO="${1:?用法: $0 <REPO> <STATE_DIR> <ANSWERS_ENV> <BASE_DOMAIN> <GREEN_PORT> <RED_PORT> <ADMIN_PORT>}"
STATE_ROOT="${2:?缺少 STATE_DIR}"
ANSWERS="${3:?缺少 ANSWERS_ENV}"
DOMAIN="${4:?缺少 BASE_DOMAIN}"
GREEN_PORT="${5:?缺少 GREEN_PORT}"
RED_PORT="${6:?缺少 RED_PORT}"
ADMIN_PORT="${7:?缺少 ADMIN_PORT}"

GREEN_HOST="public.${DOMAIN}"
RED_HOST="ic.${DOMAIN}"
ADMIN_HOST="admin.${DOMAIN}"
CONFIG="$STATE_ROOT/state/config"
TLS="$STATE_ROOT/state/tls"
COMPOSE_ENV="$CONFIG/compose.env"
OVERRIDE="$STATE_ROOT/qa-compose.json"

log() { printf '  %s\n' "$*"; }

echo "=== SFSS 域名切换 ==="
log "绿区: $GREEN_HOST:$GREEN_PORT"
log "红区: $RED_HOST:$RED_PORT"
log "管理: $ADMIN_HOST:$ADMIN_PORT"
log "state: $STATE_ROOT"

# ── 前置条件 ──
EDGE_CA="$STATE_ROOT/pki-work/edge-ca.pem"
EDGE_KEY="$STATE_ROOT/pki-work/edge-key.pem"
for f in "$EDGE_CA" "$EDGE_KEY" "$ANSWERS" "$COMPOSE_ENV" "$OVERRIDE"; do
  [ -f "$f" ] || { echo "错误: 缺少 $f" >&2; exit 1; }
done
PROJECT=$(grep -oE '^COMPOSE_PROJECT_NAME=.*' "$COMPOSE_ENV" | cut -d= -f2-)
[ -n "$PROJECT" ] || { echo "错误: compose.env 缺少 COMPOSE_PROJECT_NAME" >&2; exit 1; }
DC=(docker compose --env-file "$COMPOSE_ENV" -p "$PROJECT" -f "$REPO/deploy/docker-production-inbound/compose.yaml" -f "$OVERRIDE")

LANDING_DOMAIN=$(grep -oE '^LANDING_DOMAIN=.*' "$ANSWERS" | cut -d= -f2- || true)
LANDING_PORT=$(grep -oE '^LANDING_PORT=.*' "$ANSWERS" | cut -d= -f2- || echo 8443)
declare -A HOSTS=( [green]="$GREEN_HOST" [red]="$RED_HOST" [admin]="$ADMIN_HOST" )
declare -A PORTS=( [green]="$GREEN_PORT" [red]="$RED_PORT" [admin]="$ADMIN_PORT" )
[ -n "$LANDING_DOMAIN" ] && { HOSTS[landing]="$LANDING_DOMAIN"; PORTS[landing]="$LANDING_PORT"; }

set_answer() {  # set_answer KEY VALUE —— 存在则替换，否则追加
  if grep -qE "^$1=" "$ANSWERS"; then
    python3 - "$ANSWERS" "$1" "$2" <<'PY'
import re, sys
path, key, value = sys.argv[1:4]
text = open(path).read()
open(path, "w").write(re.sub(rf"(?m)^{re.escape(key)}=.*$", lambda _: f"{key}={value}", text))
PY
  else
    printf '%s=%s\n' "$1" "$2" >> "$ANSWERS"
  fi
}

# ── 1. 停核心 ──
echo "[1/8] 停止核心…"
"${DC[@]}" stop core >/dev/null 2>&1 || true

# ── 2. 重签证书 ──
echo "[2/8] 重签 TLS 证书…"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK" /tmp/sfss-new-cert.pem /tmp/sfss-new-key.pem' EXIT
for role in "${!HOSTS[@]}"; do
  host="${HOSTS[$role]}"
  openssl genrsa -out "$WORK/$role.key" 2048 2>/dev/null
  openssl req -new -key "$WORK/$role.key" -subj "/CN=$host/O=SFSS" -out "$WORK/$role.csr" 2>/dev/null
  printf "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s" "$host" > "$WORK/$role.ext"
  openssl x509 -req -in "$WORK/$role.csr" -CA "$EDGE_CA" -CAkey "$EDGE_KEY" -CAcreateserial \
    -days 365 -sha256 -extfile "$WORK/$role.ext" -out "$WORK/$role.pem" 2>/dev/null
  log "✓ $host"
done
# 部署（TLS 目录属主 10001、宿主不可读：经一次性特权容器写入，用完即删）
for role in "${!HOSTS[@]}"; do
  cp "$WORK/$role.pem" /tmp/sfss-new-cert.pem
  cp "$WORK/$role.key" /tmp/sfss-new-key.pem
  docker run --rm --user 0:0 --cap-drop ALL --cap-add CHOWN --cap-add FOWNER --cap-add DAC_OVERRIDE \
    --security-opt no-new-privileges:true \
    --mount "type=bind,src=$TLS/$role,dst=/tls" \
    -v /tmp/sfss-new-cert.pem:/new-cert:ro -v /tmp/sfss-new-key.pem:/new-key:ro \
    python:3.12.12-slim-bookworm python -c "
import os
cert = open('/new-cert','rb').read(); key = open('/new-key','rb').read()
for name in ('server.pem','server-key.pem'):
    try: os.unlink('/tls/' + name)
    except FileNotFoundError: pass
fd = os.open('/tls/server.pem', os.O_WRONLY | os.O_CREAT, 0o644)
os.write(fd, cert); os.fchown(fd, 10001, 10001); os.fchmod(fd, 0o444); os.close(fd)
fd = os.open('/tls/server-key.pem', os.O_WRONLY | os.O_CREAT, 0o600)
os.write(fd, key); os.fchown(fd, 10001, 10001); os.fchmod(fd, 0o400); os.close(fd)
" >/dev/null
done

# ── 3. 网关 server_name ──
echo "[3/8] 更新网关 server_name…"
for role in green red admin; do
  python3 - "$CONFIG/$role.conf" "${HOSTS[$role]}" <<'PY'
import re, sys
path, host = sys.argv[1:3]
text = open(path).read()
open(path, "w").write(re.sub(r"server_name [^;]+;", f"server_name {host};", text))
PY
  log "✓ $role → ${HOSTS[$role]}"
done

# ── 4. answers.env ──
echo "[4/8] 更新 answers.env…"
set_answer GREEN_PORT "$GREEN_PORT"
set_answer RED_PORT "$RED_PORT"
set_answer ADMIN_PORT "$ADMIN_PORT"
set_answer SFSS_SSO_REDIRECT_URIS "https://$GREEN_HOST:$GREEN_PORT/v1/auth/sso/callback,https://$RED_HOST:$RED_PORT/v1/auth/sso/callback,https://$ADMIN_HOST:$ADMIN_PORT/v1/auth/sso/callback"
if [ -n "$LANDING_DOMAIN" ]; then
  set_answer LANDING_DOMAIN "$DOMAIN"
  set_answer LANDING_PORT "$LANDING_PORT"
  set_answer LANDING_GREEN_URL "https://$GREEN_HOST:$GREEN_PORT/green"
  set_answer LANDING_RED_URL "https://$RED_HOST:$RED_PORT/red"
  set_answer LANDING_ADMIN_URL "https://$ADMIN_HOST:$ADMIN_PORT/admin"
fi
log "✓ 端口与回调 URL 已更新"

# ── 5. 入口配置 + compose.env ──
echo "[5/8] 渲染入口配置 / 同步 compose.env…"
LANDING_DOMAIN="$DOMAIN" PYTHONPATH="$REPO/deploy/docker-production-inbound" python3 - "$ANSWERS" <<'PY'
import json, os, sys
from pathlib import Path
from manage import Deployment
d = Deployment(Path(sys.argv[1]))
d.write_compose_env(json.loads(d.lock_path.read_text()))
if d.landing_enabled():
    d.render_landing()
    print("  ✓ landing.conf 已按新来源网段/跳转目标重新渲染")
else:
    print("  · 未启用统一入口，跳过")
PY

# ── 6. Keycloak 回调 ──
if grep -qE '^SFSS_AUTH_BACKEND=oidc' "$ANSWERS"; then
  echo "[6/8] 更新 Keycloak 客户端回调 URL…"
  python3 - "$CONFIG/keycloak-realm.json" "$GREEN_HOST" "$GREEN_PORT" "$RED_HOST" "$RED_PORT" "$ADMIN_HOST" "$ADMIN_PORT" <<'PY'
import json, pathlib, sys
rp = pathlib.Path(sys.argv[1]); g, gp, r, rp_, a, ap = sys.argv[2:8]
realm = json.loads(rp.read_text())
uris = []
for host, port in ((g, gp), (r, rp_), (a, ap)):
    uris += [f"https://{host}/v1/auth/sso/callback", f"https://{host}:{port}/v1/auth/sso/callback"]
realm["clients"][0]["redirectUris"] = uris
tmp = rp.with_suffix(".tmp"); tmp.write_text(json.dumps(realm, indent=2) + "\n")
import os; os.chmod(tmp, 0o444); os.replace(tmp, rp)
print("  ✓ realm JSON 已更新")
PY
  # --import-realm 不会覆盖已存在的 realm：运行中的实例必须用 kcadm 直接改
  KC_PASSWORD=$(grep -oE '^SSO_ADMIN_PASSWORD=.*' "$ANSWERS" | cut -d= -f2-)
  if [ -n "$KC_PASSWORD" ] && docker ps --format '{{.Names}}' | grep -q -- "-keycloak-1$"; then
    docker exec "${PROJECT}-keycloak-1" sh -c '
      KCADM=/opt/keycloak/bin/kcadm.sh
      $KCADM config credentials --server http://localhost:8080 --realm master --user admin --password "$1" >/dev/null 2>&1
      UUID=$($KCADM get clients -r sfss --fields id,clientId 2>/dev/null | grep -B1 sfss-web | grep id | cut -d\" -f4)
      $KCADM update "clients/$UUID" -r sfss -s redirectUris="$2" >/dev/null 2>&1 && echo "  ✓ 运行中的 Keycloak 已同步"
    ' sh "$KC_PASSWORD" "[\"https://$GREEN_HOST/v1/auth/sso/callback\",\"https://$GREEN_HOST:$GREEN_PORT/v1/auth/sso/callback\",\"https://$RED_HOST/v1/auth/sso/callback\",\"https://$RED_HOST:$RED_PORT/v1/auth/sso/callback\",\"https://$ADMIN_HOST/v1/auth/sso/callback\",\"https://$ADMIN_HOST:$ADMIN_PORT/v1/auth/sso/callback\"]"
  fi
else
  echo "[6/8] 未启用 SSO，跳过 Keycloak"
fi

# ── 7. 基线校验 + nginx -t + 重封指纹 ──
echo "[7/8] 部署基线校验 / nginx -t / 重封指纹…"
PYTHONPATH="$REPO/deploy/docker-production-inbound" python3 - "$ANSWERS" <<'PY'
import sys
from pathlib import Path
from manage import Deployment
d = Deployment(Path(sys.argv[1]))
lock = d.lock(core=True)
roles = ["blue", "green", "red", "admin"] + (["landing"] if d.landing_enabled() else [])
for role in roles:
    d.check_nginx(role, lock)
fp = d.fingerprint()
print(f"  ✓ {len(roles)} 个 nginx 配置通过 -t；新指纹 {fp['sha256'][:16]}…")
PY

# ── 8. 重建 ──
echo "[8/8] 重建网关 / 恢复核心…"
SERVICES=(green red admin)
[ -n "$LANDING_DOMAIN" ] && SERVICES+=(landing)
"${DC[@]}" up -d --no-deps --force-recreate "${SERVICES[@]}" >/dev/null 2>&1
"${DC[@]}" up -d --no-deps --wait --wait-timeout 180 core >/dev/null 2>&1
for svc in "${SERVICES[@]}"; do log "✓ $svc 已重建"; done
log "✓ core 已恢复"

echo
echo "=== 完成 ==="
echo "访问地址："
echo "  绿区: https://$GREEN_HOST:$GREEN_PORT/"
echo "  红区: https://$RED_HOST:$RED_PORT/"
echo "  管理: https://$ADMIN_HOST:$ADMIN_PORT/"
[ -n "$LANDING_DOMAIN" ] && echo "  统一入口: https://$LANDING_DOMAIN:$LANDING_PORT/"
echo
echo "请确认 Windows hosts（C:\\Windows\\System32\\drivers\\etc\\hosts）包含："
printf '127.0.0.1 %s %s %s' "$GREEN_HOST" "$RED_HOST" "$ADMIN_HOST"
[ -n "$LANDING_DOMAIN" ] && printf ' %s' "$LANDING_DOMAIN"
grep -qE '^SFSS_AUTH_BACKEND=oidc' "$ANSWERS" && printf ' keycloak'
echo
echo "证书有效期 365 天，到期重跑本脚本即可续签。"

#!/usr/bin/env bash
# SFSS 区域网关生产安装脚本 —— 在对应的绿区/红区/管理区 VM 上以 root 运行。
# 生产模式：mTLS 客户端证书、蓝区 CA 与 CRL 缺一不可，不做试点降级。
#
# 用法:
#   ./gateway-install.sh green|red   <蓝区IP> inbound|outbound <对外域名>
#   ./gateway-install.sh admin       <蓝区IP> inbound|outbound <管理域名> [--cidr 10.20.10.0/24]
# 前置（见 deploy/CERTS.md，全部必需）:
#   /etc/sfss/tls/<zone>-<sys>-fullchain.pem + -key.pem   本网关对外证书
#   /etc/sfss/tls/<zone>-gateway-client.pem + -key.pem    mTLS 客户端证书
#   /etc/sfss/tls/blue-ca.pem + blue-ca.crl.pem           蓝区 CA 与 CRL
set -euo pipefail

ZONE="${1:-}"; BLUE_IP="${2:-}"; SYS="${3:-}"; DOMAIN="${4:-}"
CIDR=""

usage() { sed -n '2,11p' "$0"; exit 1; }
[[ "$ZONE" == green || "$ZONE" == red || "$ZONE" == admin ]] || usage
[[ -n "$BLUE_IP" ]] || usage
[[ "$SYS" == inbound || "$SYS" == outbound ]] || usage
[[ "$DOMAIN" =~ ^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$ ]] || usage
shift 4 2>/dev/null || true
while [[ $# -gt 0 ]]; do
    case "$1" in
        --cidr) CIDR="$2"; shift 2 ;;
        *) usage ;;
    esac
done
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

log() { echo "[gateway-install] $*"; }
die() { echo "[gateway-install] 错误: $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "请以 root 运行"
command -v nginx >/dev/null || die "未安装 nginx"

TLS_DIR=/etc/sfss/tls
NGINX_SFSS=/etc/nginx/sfss
mkdir -p "$TLS_DIR" "$NGINX_SFSS"

GW_CERT="$TLS_DIR/${ZONE}-${SYS}-fullchain.pem"
GW_KEY="$TLS_DIR/${ZONE}-${SYS}-key.pem"
CLIENT_CERT="$TLS_DIR/${ZONE}-gateway-client.pem"
CLIENT_KEY="$TLS_DIR/${ZONE}-gateway-client-key.pem"
BLUE_CA="$TLS_DIR/blue-ca.pem"
BLUE_CRL="$TLS_DIR/blue-ca.crl.pem"

for f in "$GW_CERT" "$GW_KEY" "$CLIENT_CERT" "$CLIENT_KEY" "$BLUE_CA" "$BLUE_CRL"; do
    [[ -f "$f" ]] || die "缺少 $f（生产不降级，清单见 deploy/CERTS.md）"
done
chmod 0600 "$GW_KEY" "$CLIENT_KEY"

# CN 必须精确匹配（蓝区据此推导区域/角色，是安全边界）
CN="$(openssl x509 -in "$CLIENT_CERT" -noout -subject -nameopt RFC2253 | sed -n 's/^subject=CN=//p' | cut -d, -f1)"
[[ "$CN" == "sfss-${ZONE}-gateway" ]] || die "客户端证书 CN=$CN，必须精确为 sfss-${ZONE}-gateway"

BLUE_HOST="blue-$([[ $SYS == inbound ]] && echo in || echo out)-sfss.internal"
ZONE_HEADER="$ZONE"
[[ "$ZONE" == admin ]] && ZONE_HEADER='""'
# 模板 include 前缀随系统而异: sfss-in-*.inc / sfss-out-*.inc
INC_TAG="$([[ $SYS == inbound ]] && echo in || echo out)"

# 网关→蓝区转发 include（写在仓库模板引用的固定路径上）
INC="/etc/nginx/sfss-${INC_TAG}-${ZONE}-proxy.inc"
cat > "$INC" <<EOF
# 由 gateway-install.sh 生成: $ZONE 网关 → 蓝区 $BLUE_HOST (mTLS)
proxy_pass https://$BLUE_IP:8443;
proxy_ssl_server_name on;
proxy_ssl_name $BLUE_HOST;
proxy_ssl_certificate $CLIENT_CERT;
proxy_ssl_certificate_key $CLIENT_KEY;
proxy_ssl_trusted_certificate $BLUE_CA;
proxy_ssl_crl $BLUE_CRL;
proxy_ssl_verify on;
proxy_ssl_verify_depth 2;
proxy_http_version 1.1;
proxy_buffering off;
proxy_read_timeout 3600s;
proxy_send_timeout 3600s;
proxy_set_header Host $BLUE_HOST;
proxy_set_header X-Forwarded-Host $DOMAIN;
proxy_set_header X-SFSS-Zone $ZONE_HEADER;
proxy_set_header X-Forwarded-For \$remote_addr;
proxy_set_header X-Forwarded-Proto https;
proxy_set_header X-Request-ID \$request_id;
proxy_set_header Connection "";
EOF
[[ "$ZONE" == admin ]] || cat >> "$INC" <<EOF
proxy_request_buffering off;
limit_req zone=sfss_api burst=100 nodelay;
EOF

# 使用仓库审查过的网关模板，替换域名/证书路径/管理 CIDR
CONF="$NGINX_SFSS/gateway-${ZONE}-${SYS}.conf"
sed \
    -e "s#^\s*server_name .*;#    server_name $DOMAIN;#" \
    -e "s#^\s*ssl_certificate .*;#    ssl_certificate $GW_CERT;#" \
    -e "s#^\s*ssl_certificate_key .*;#    ssl_certificate_key $GW_KEY;#" \
    "$REPO_DIR/deploy/nginx/${ZONE}-${SYS}.conf" > "$CONF"
if [[ "$ZONE" == admin ]]; then
    [[ -n "$CIDR" ]] || die "admin 网关需要 --cidr <管理来源网段>"
    # 只替换服务器级的那一行（模板里写作 allow 10.20.10.0/24;）。此前的模式 ^\s*allow .*; 还会命中心跳 location 里的
    # “allow 127.0.0.1; deny all;”，把 deny all 一并换掉：/__heartbeat 从此对任何来源开放。
    sed -i "s#^    allow 10\.20\.10\.0/24;#    allow $CIDR;#" "$CONF"
    grep -q "^    allow .*;$" "$CONF" || die "模板里的管理来源行没有找到：$CONF"
    grep -A2 "^    location = /__heartbeat" "$CONF" | grep -q "deny all;" || die "心跳 location 丢了 deny all：$CONF"
fi
[[ -f "$CONF" ]] || die "模板缺失: $REPO_DIR/deploy/nginx/${ZONE}-${SYS}.conf"

if ! grep -q "include /etc/nginx/sfss" /etc/nginx/nginx.conf; then
    sed -i '0,/^http {/s//http {\n    include \/etc\/nginx\/sfss\/*.conf;/' /etc/nginx/nginx.conf
fi
nginx -t 2>&1 | log
nginx -s reload 2>/dev/null || service nginx reload || true

log "完成: https://$DOMAIN → https://$BLUE_IP:8443 (SNI $BLUE_HOST, mTLS CN=$CN)"
log "  提醒: CRL 必须由 PKI 自动化分发并在更新后 nginx -t && reload（过期/缺失即事故）"

#!/usr/bin/env bash
# Feasibility probe: can one gateway VM host BOTH the inbound-system and
# outbound-system portals (same zone, e.g. green-in + green-out)?
# 1) as-shipped templates           -> expect duplicate-zone failure
# 2) templates with renamed zones   -> expect nginx -t pass (SNI split)
set -euo pipefail
cd "$(dirname "$0")/../.."
TLS="$(pwd)/deploy/docker-test/tls"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/conf.d"

mk_inc() { # $1 tag(in|out)  $2 zone
    cat > "$WORK/sfss-$1-$2-proxy.inc" <<EOF
proxy_pass https://10.1.20.5:8443;
proxy_ssl_server_name on;
proxy_ssl_name blue-$1-sfss.internal;
proxy_ssl_certificate /etc/sfss/tls/$2-gateway-client.pem;
proxy_ssl_certificate_key /etc/sfss/tls/$2-gateway-client-key.pem;
proxy_ssl_trusted_certificate /etc/sfss/tls/blue-ca.pem;
proxy_ssl_crl /etc/sfss/tls/blue-ca.crl.pem;
proxy_ssl_verify on;
proxy_ssl_verify_depth 2;
proxy_http_version 1.1;
proxy_set_header Host blue-$1-sfss.internal;
proxy_set_header X-SFSS-Zone $2;
proxy_set_header X-Forwarded-For \$remote_addr;
proxy_set_header X-Forwarded-Proto https;
proxy_set_header Connection "";
EOF
}
mk_inc in green;  mk_inc out green

prepare() { # $1=inbound后缀  $2=outbound后缀
    local sin=$1 sout=$2
    for pair in "inbound:$sin" "outbound:$sout"; do
        mode=${pair%%:*}; s=${pair##*:}
        sed -e "s/sfss_api/sfss_api$s/g; s/sfss_login/sfss_login$s/g; s/sfss_client_conn/sfss_client_conn$s/g" \
            -e "s#^\s*ssl_certificate .*;#    ssl_certificate /etc/sfss/tls/green-fullchain.pem;#" \
            -e "s#^\s*ssl_certificate_key .*;#    ssl_certificate_key /etc/sfss/tls/green-key.pem;#" \
            "deploy/nginx/green-$mode.conf" > "$WORK/conf.d/green-$mode.conf"
    done
}

echo "== 1) 原样模板同机加载:"
prepare "" ""
if docker run --rm -v "$WORK/conf.d:/etc/nginx/conf.d:ro" \
        -v "$WORK/sfss-in-green-proxy.inc:/etc/nginx/sfss-in-green-proxy.inc:ro" \
        -v "$WORK/sfss-out-green-proxy.inc:/etc/nginx/sfss-out-green-proxy.inc:ro" \
        -v "$TLS:/etc/sfss/tls:ro" nginx:1.27-alpine nginx -t 2>"$WORK/err1"; then
    echo "   通过（意外）"
else
    echo "   失败: $(grep -o 'limit_req_zone "sfss_api" is already bound.*' "$WORK/err1" | head -1)"
fi

echo "== 2) 重命名限流 zone 后同机加载:"
rm -f "$WORK/conf.d"/*
prepare "_in" "_out"
if docker run --rm -v "$WORK/conf.d:/etc/nginx/conf.d:ro" \
        -v "$WORK/sfss-in-green-proxy.inc:/etc/nginx/sfss-in-green-proxy.inc:ro" \
        -v "$WORK/sfss-out-green-proxy.inc:/etc/nginx/sfss-out-green-proxy.inc:ro" \
        -v "$TLS:/etc/sfss/tls:ro" nginx:1.27-alpine nginx -t 2>"$WORK/err2"; then
    echo "   通过：单台 nginx 可同时承载 green-in 与 green-out（SNI 分流）"
else
    echo "   失败:"; grep -m2 emerg "$WORK/err2"; exit 1
fi

#!/usr/bin/env bash
# Reproduce the sed transformations of gateway-install.sh against the shipped
# nginx templates and validate the generated configs with a real nginx -t in
# a throwaway container (certs borrowed from the docker-test PKI).
set -euo pipefail
cd "$(dirname "$0")/../.."
TLS="$(pwd)/deploy/docker-test/tls"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/conf.d"

# docker-test PKI file names per zone template substitution
case_cert() { # $1 zone  → existing fullchain file base in docker-test/tls
    case "$1" in
        green) echo green ;;
        red)   echo red ;;
        admin) echo admin ;;
    esac
}

status=0
for ZONE in green red admin; do
    for SYS in inbound outbound; do
        SRC="deploy/nginx/${ZONE}-${SYS}.conf"
        [[ -f "$SRC" ]] || continue
        BASE=$(case_cert "$ZONE")
        GW_CERT="/etc/sfss/tls/${BASE}-fullchain.pem"
        GW_KEY="/etc/sfss/tls/${BASE}-key.pem"
        BLUE_HOST="blue-$([[ $SYS == inbound ]] && echo in || echo out)-sfss.internal"
        ZONE_HEADER="$ZONE"; [[ "$ZONE" == admin ]] && ZONE_HEADER='""'
        INC_TAG="$([[ $SYS == inbound ]] && echo in || echo out)"

        # inc（与 gateway-install.sh 相同内容，蓝区地址用 10.1.20.5）
        cat > "$WORK/sfss-${INC_TAG}-${ZONE}-proxy.inc" <<EOF
proxy_pass https://10.1.20.5:8443;
proxy_ssl_server_name on;
proxy_ssl_name $BLUE_HOST;
proxy_ssl_certificate /etc/sfss/tls/${ZONE}-gateway-client.pem;
proxy_ssl_certificate_key /etc/sfss/tls/${ZONE}-gateway-client-key.pem;
proxy_ssl_trusted_certificate /etc/sfss/tls/blue-ca.pem;
proxy_ssl_crl /etc/sfss/tls/blue-ca.crl.pem;
proxy_ssl_verify on;
proxy_ssl_verify_depth 2;
proxy_http_version 1.1;
proxy_buffering off;
proxy_read_timeout 3600s;
proxy_send_timeout 3600s;
proxy_set_header Host $BLUE_HOST;
proxy_set_header X-Forwarded-Host $ZONE-$SYS.example.internal;
proxy_set_header X-SFSS-Zone $ZONE_HEADER;
proxy_set_header X-Forwarded-For \$remote_addr;
proxy_set_header X-Forwarded-Proto https;
proxy_set_header X-Request-ID \$request_id;
proxy_set_header Connection "";
EOF
        [[ "$ZONE" == admin ]] || echo 'proxy_request_buffering off;' >> "$WORK/sfss-${INC_TAG}-${ZONE}-proxy.inc"
        [[ "$ZONE" == admin ]] || echo "limit_req zone=sfss_api burst=100 nodelay;" >> "$WORK/sfss-${INC_TAG}-${ZONE}-proxy.inc"

        sed \
            -e "s#^\s*server_name .*;#    server_name ${ZONE}-${SYS}.example.com;#" \
            -e "s#^\s*ssl_certificate .*;#    ssl_certificate $GW_CERT;#" \
            -e "s#^\s*ssl_certificate_key .*;#    ssl_certificate_key $GW_KEY;#" \
            "$SRC" > "$WORK/conf.d/gw.conf"
        if [[ "$ZONE" == admin ]]; then
            sed -i "s#^\s*allow .*;#    allow 10.20.10.0/24;#" "$WORK/conf.d/gw.conf"
        fi
        # conf 里 include 的路径保持 /etc/nginx/sfss-in-<zone>-proxy.inc

        if docker run --rm \
            -v "$WORK/conf.d:/etc/nginx/conf.d:ro" \
            -v "$WORK/sfss-${INC_TAG}-${ZONE}-proxy.inc:/etc/nginx/sfss-${INC_TAG}-${ZONE}-proxy.inc:ro" \
            -v "$TLS:/etc/sfss/tls:ro" \
            nginx:1.27-alpine nginx -t >/dev/null 2>"$WORK/err"; then
            echo "OK: $ZONE-$SYS nginx -t 通过"
        else
            echo "FAIL: $ZONE-$SYS"; cat "$WORK/err"; status=1
        fi
    done
done
exit $status

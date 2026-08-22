#!/usr/bin/env bash
# Allow host-browser (127.0.0.1:8443) green uploads: Docker Desktop's
# published-port proxy arrives from the blue bridge as 10.1.20.1, so the
# inbound upload CIDR policy must additionally admit that single address.
set -euo pipefail
cd "$(dirname "$0")"

TOK=$(docker compose exec -T admin-client curl -sS --cacert /etc/sfss/tls/edge-ca.pem \
    -X POST https://admin-in.sfss.example.internal/v1/auth/login \
    -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"admin123"}' \
    | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')

docker compose exec -T admin-client curl -sS --cacert /etc/sfss/tls/edge-ca.pem \
    -X PUT https://admin-in.sfss.example.internal/v1/admin/network-policy \
    -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
    -d '{"inbound_upload_cidrs":["10.10.10.0/24","10.1.20.1/32","127.0.0.1/32","::1/128"]}'
echo

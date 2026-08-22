#!/usr/bin/env bash
# Re-scan the two scanner-error quarantined objects now that ClamAV is back.
set -euo pipefail
cd "$(dirname "$0")"
ADMIN=https://admin-in.sfss.example.internal

docker exec sfss-inbound-test-blue-core-1 python3 - <<'PY'
import socket
with socket.create_connection(("10.1.20.10", 3310), timeout=5) as sock:
    sock.sendall(b"zPING\0")
    print("clamd PING ->", sock.recv(64).decode(errors="replace").strip("\x00"))
PY

TOK=$(docker compose exec -T admin-client curl -sS --cacert /etc/sfss/tls/edge-ca.pem \
    -X POST "$ADMIN/v1/auth/login" -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"admin123"}' \
    | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')

for OID in 0268ed2e-c04f-495e-8ef8-3092c4f61d43 3e5787c4-3625-4a5a-b6f9-a427a081861c; do
    docker compose exec -T admin-client curl -sS --cacert /etc/sfss/tls/edge-ca.pem \
        -X POST "$ADMIN/v1/admin/objects/$OID/rescan" \
        -H "Authorization: Bearer $TOK" -o /dev/null -w "rescan $OID: %{http_code}\n"
done

for _ in $(seq 1 60); do
    docker compose exec -T admin-client curl -sS --cacert /etc/sfss/tls/edge-ca.pem \
        "$ADMIN/v1/admin/overview" -H "Authorization: Bearer $TOK" -o /tmp/overview.json 2>/dev/null || true
    STATES=$(docker compose exec -T green-client curl -sS --cacert /etc/sfss/tls/edge-ca.pem \
        "https://green-in.sfss.example.internal/v1/objects" \
        -H "Authorization: Bearer $(docker compose exec -T green-client curl -sS --cacert /etc/sfss/tls/edge-ca.pem -X POST https://green-in.sfss.example.internal/v1/auth/login -H 'Content-Type: application/json' -d '{"username":"alice","password":"alice123"}' | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')" \
        | python3 -c 'import json,sys; print(", ".join(f"{o[\"filename\"]}={o[\"state\"]}" for o in json.load(sys.stdin)["objects"]))')
    echo "  states: $STATES"
    case "$STATES" in *quarantined*|*pending_scan*|*scanning*) sleep 5;; *) break;; esac
done

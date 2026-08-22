#!/usr/bin/env bash
# End-to-end drill for the SFSS inbound-system docker test environment.
#
# Green upload -> blue isolation -> real ClamAV scan -> released buffer ->
# red read-only download, executed by in-zone client containers through the
# mTLS zone gateways, plus EICAR rejection and cross-zone negative checks.
set -euo pipefail
cd "$(dirname "$0")"

CA=/etc/sfss/tls/edge-ca.pem
GREEN=https://green-in.sfss.example.internal
RED=https://red-in.sfss.example.internal
ADMIN=https://admin-in.sfss.example.internal
STAGE=.test-stage

gcurl() { docker compose exec -T green-client  curl -sS --cacert "$CA" "$@"; }
rcurl() { docker compose exec -T red-client    curl -sS --cacert "$CA" "$@"; }
acurl() { docker compose exec -T admin-client  curl -sS --cacert "$CA" "$@"; }

jget() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)" 2>/dev/null || echo ""; }

step() { echo; echo "=== $* ==="; }
pass() { echo "  [PASS] $*"; }
fail() { echo "  [FAIL] $*" >&2; exit 1; }

rm -rf "$STAGE"; mkdir -p "$STAGE"

step "0/7 waiting for gateways and ClamAV-backed readiness (first CVDB download can take minutes)"
for pair in "green-client $GREEN" "red-client $RED" "admin-client $ADMIN"; do
    set -- $pair
    ok=""
    for _ in $(seq 1 60); do
        docker compose exec -T "$1" curl -s --cacert "$CA" -o /dev/null -w '%{http_code}' "$2/health" 2>/dev/null | grep -qx 200 && { ok=yes; break; }
        sleep 2
    done
    [ "$ok" = yes ] || fail "$2 not healthy"
done
pass "green/red/admin gateways healthy from inside their zone networks"
ready=""
for _ in $(seq 1 120); do
    code=$(acurl -o /tmp/ready.json -w '%{http_code}' "$ADMIN/ready" 2>/dev/null || true)
    [ "$code" = 200 ] && { ready=yes; break; }
    sleep 5
done
[ "$ready" = yes ] || fail "core /ready never reached 200"
docker compose cp admin-client:/tmp/ready.json "$STAGE/ready.json" >/dev/null 2>&1 || acurl -o /dev/null "$ADMIN/ready"
grep -q 'clamav' "$STAGE/ready.json" || fail "ready payload missing clamav marker"
pass "core ready, scanner: $(jget "d['scanners'][0]['name'] + '=' + d['scanners'][0]['status']" < "$STAGE/ready.json")"

step "1/7 management plane: admin login + green-zone source-IP policy"
acurl -X POST "$ADMIN/v1/auth/login" -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"admin123"}' > "$STAGE/admin-login.json"
ADMIN_TOKEN=$(jget "d['token']" < "$STAGE/admin-login.json")
[ -n "${ADMIN_TOKEN:-}" ] || { cat "$STAGE/admin-login.json"; fail "admin login failed"; }
acurl -X PUT "$ADMIN/v1/admin/network-policy" \
    -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
    -d '{"inbound_upload_cidrs":["10.10.10.0/24","::1/128","127.0.0.1/32"]}' > "$STAGE/netpolicy.json"
grep -q '10.10.10.0/24' "$STAGE/netpolicy.json" || { cat "$STAGE/netpolicy.json"; fail "network policy update failed"; }
pass "inbound upload CIDR policy allows the green client network (10.10.10.0/24)"

step "2/7 green zone: alice login + multipart upload session"
gcurl -X POST "$GREEN/v1/auth/login" -H 'Content-Type: application/json' \
    -d '{"username":"alice","password":"alice123"}' > "$STAGE/green-login.json"
GREEN_TOKEN=$(jget "d['token']" < "$STAGE/green-login.json")
[ -n "${GREEN_TOKEN:-}" ] || { cat "$STAGE/green-login.json"; fail "green login failed"; }
[ "$(jget "d['session_zone']" < "$STAGE/green-login.json")" = green ] || fail "green session not bound to green entrance"

FILE="$STAGE/netlist.txt"
python3 - "$FILE" <<'PY'
import sys
with open(sys.argv[1], "wb") as handle:
    handle.write(b"SFSS inbound drill netlist\n" * 262144)  # 2.5 MiB -> 3 parts at 1 MiB
PY
TOTAL=$(stat -c %s "$FILE")
SHA=$(sha256sum "$FILE" | cut -d' ' -f1)

gcurl -X POST "$GREEN/v1/uploads" \
    -H "Authorization: Bearer $GREEN_TOKEN" -H 'Content-Type: application/json' \
    -d "{\"direction\":\"inbound\",\"filename\":\"netlist.txt\",\"total_size\":$TOTAL,\"expected_sha256\":\"$SHA\"}" \
    > "$STAGE/session.json"
UPLOAD_ID=$(jget "d['id']" < "$STAGE/session.json")
CHUNK=$(jget "d['chunk_size']" < "$STAGE/session.json")
[ -n "${UPLOAD_ID:-}" ] || { cat "$STAGE/session.json"; fail "upload session creation failed"; }
PASS_COUNT=$(( (TOTAL + CHUNK - 1) / CHUNK ))
pass "session $UPLOAD_ID created (chunk=$CHUNK, parts=$PASS_COUNT)"

step "3/7 green zone: upload $PASS_COUNT parts with per-part SHA-256"
docker compose cp "$FILE" green-client:/tmp/netlist.txt >/dev/null
PART=1
OFFSET=0
while [ "$OFFSET" -lt "$TOTAL" ]; do
    SIZE=$(( TOTAL - OFFSET )); [ "$SIZE" -gt "$CHUNK" ] && SIZE=$CHUNK
    dd if="$FILE" of="$STAGE/part-$PART" bs=1024 skip=$((OFFSET / 1024)) count=$(( (SIZE + 1023) / 1024 )) 2>/dev/null
    truncate -s "$SIZE" "$STAGE/part-$PART"
    PART_SHA=$(sha256sum "$STAGE/part-$PART" | cut -d' ' -f1)
    docker compose cp "$STAGE/part-$PART" green-client:/tmp/part-$PART >/dev/null
    CODE=$(gcurl -X PUT "$GREEN/v1/uploads/$UPLOAD_ID/parts/$PART" \
        -H "Authorization: Bearer $GREEN_TOKEN" -H "X-Part-SHA256: $PART_SHA" \
        --data-binary "@/tmp/part-$PART" -o /tmp/part.resp -w '%{http_code}')
    [ "$CODE" = 200 ] || { gcurl -o - "$GREEN/v1/me" -H "Authorization: Bearer $GREEN_TOKEN" >/dev/null 2>&1 || true
        docker compose exec -T green-client cat /tmp/part.resp 2>/dev/null; fail "part $PART upload returned $CODE"; }
    echo "  part $PART ($SIZE bytes) accepted"
    OFFSET=$((OFFSET + SIZE)); PART=$((PART + 1))
done
gcurl -X POST "$GREEN/v1/uploads/$UPLOAD_ID/complete" \
    -H "Authorization: Bearer $GREEN_TOKEN" > "$STAGE/complete.json"
OBJECT_ID=$(jget "d['id']" < "$STAGE/complete.json")
[ -n "${OBJECT_ID:-}" ] || { cat "$STAGE/complete.json"; fail "upload completion failed"; }
pass "object $OBJECT_ID assembled and queued for scanning"

step "4/7 blue zone: wait for real ClamAV scan verdict"
STATE=""
for _ in $(seq 1 60); do
    gcurl "$GREEN/v1/objects/$OBJECT_ID" -H "Authorization: Bearer $GREEN_TOKEN" > "$STAGE/object.json"
    STATE=$(jget "d['state']" < "$STAGE/object.json")
    case "$STATE" in released|rejected|quarantined) break;; esac
    sleep 2
done
[ "$STATE" = released ] || { cat "$STAGE/object.json"; fail "object ended in state=$STATE"; }
pass "clean object released after ClamAV scan (state=$STATE)"

step "5/7 red zone: alice login + read-only download of the released object"
rcurl -X POST "$RED/v1/auth/login" -H 'Content-Type: application/json' \
    -d '{"username":"alice","password":"alice123"}' > "$STAGE/red-login.json"
RED_TOKEN=$(jget "d['token']" < "$STAGE/red-login.json")
[ -n "${RED_TOKEN:-}" ] || { cat "$STAGE/red-login.json"; fail "red login failed"; }
[ "$(jget "d['session_zone']" < "$STAGE/red-login.json")" = red ] || fail "red session not bound to red entrance"
rcurl "$RED/v1/objects" -H "Authorization: Bearer $RED_TOKEN" > "$STAGE/red-objects.json"
python3 - "$OBJECT_ID" "$STAGE/red-objects.json" <<'PY' || fail "released object not visible on red side"
import json,sys
rows = json.load(open(sys.argv[2]))["objects"]
assert any(r["id"] == sys.argv[1] and r["state"] == "released" for r in rows), rows
PY
rcurl "$RED/v1/objects/$OBJECT_ID/download" -H "Authorization: Bearer $RED_TOKEN" -o /tmp/downloaded.txt
docker compose cp red-client:/tmp/downloaded.txt "$STAGE/downloaded.txt" >/dev/null
GOT=$(sha256sum "$STAGE/downloaded.txt" | cut -d' ' -f1)
[ "$GOT" = "$SHA" ] || fail "downloaded SHA-256 mismatch ($GOT != $SHA)"
pass "download verified: sha256 matches, $(stat -c %s "$STAGE/downloaded.txt") bytes"

step "6/7 malware drill: EICAR upload must be rejected by ClamAV"
printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$STAGE/eicar.txt"
E_TOTAL=$(stat -c %s "$STAGE/eicar.txt")
E_SHA=$(sha256sum "$STAGE/eicar.txt" | cut -d' ' -f1)
docker compose cp "$STAGE/eicar.txt" green-client:/tmp/eicar.txt >/dev/null
gcurl -X POST "$GREEN/v1/uploads" \
    -H "Authorization: Bearer $GREEN_TOKEN" -H 'Content-Type: application/json' \
    -d "{\"direction\":\"inbound\",\"filename\":\"eicar.txt\",\"total_size\":$E_TOTAL,\"expected_sha256\":\"$E_SHA\"}" \
    > "$STAGE/eicar-session.json"
E_UPLOAD=$(jget "d['id']" < "$STAGE/eicar-session.json")
gcurl -X PUT "$GREEN/v1/uploads/$E_UPLOAD/parts/1" \
    -H "Authorization: Bearer $GREEN_TOKEN" -H "X-Part-SHA256: $E_SHA" \
    --data-binary "@/tmp/eicar.txt" -o /dev/null
gcurl -X POST "$GREEN/v1/uploads/$E_UPLOAD/complete" \
    -H "Authorization: Bearer $GREEN_TOKEN" > "$STAGE/eicar-complete.json"
E_OBJECT=$(jget "d['id']" < "$STAGE/eicar-complete.json")
E_STATE=""
for _ in $(seq 1 60); do
    gcurl "$GREEN/v1/objects/$E_OBJECT" -H "Authorization: Bearer $GREEN_TOKEN" > "$STAGE/eicar-object.json"
    E_STATE=$(jget "d['state']" < "$STAGE/eicar-object.json")
    case "$E_STATE" in rejected|quarantined|released) break;; esac
    sleep 2
done
[ "$E_STATE" = rejected ] || { cat "$STAGE/eicar-object.json"; fail "EICAR object state=$E_STATE (expected rejected)"; }
pass "EICAR correctly rejected by real ClamAV (state=$E_STATE)"

step "7/7 negative checks: zone separation and entrance binding"
CODE=$(rcurl -o /dev/null -w '%{http_code}' "$RED/v1/me" -H "Authorization: Bearer $GREEN_TOKEN" || true)
[ "$CODE" = 401 ] || fail "green session usable on red entrance (HTTP $CODE)"
pass "green-entrance session rejected at red entrance (401)"

CODE=$(rcurl -o /dev/null -w '%{http_code}' -X POST "$RED/v1/uploads" \
    -H "Authorization: Bearer $RED_TOKEN" -H 'Content-Type: application/json' \
    -d '{"direction":"inbound","filename":"x","total_size":1}' || true)
[ "$CODE" = 404 ] || fail "red gateway exposes an upload route (HTTP $CODE)"
pass "no upload route on the red gateway (404 at the edge)"

CODE=$(gcurl -o /dev/null -w '%{http_code}' "$GREEN/v1/objects/$OBJECT_ID/download" \
    -H "Authorization: Bearer $GREEN_TOKEN" || true)
[ "$CODE" = 404 ] || fail "green gateway exposes a download route (HTTP $CODE)"
pass "no download route on the green gateway (404 at the edge)"

BLUE_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' sfss-inbound-test-blue-core-1 2>/dev/null | head -c 12)
if docker compose exec -T green-client sh -c "nslookup blue-in-sfss.internal >/dev/null 2>&1"; then
    fail "green zone can resolve the blue core DNS name"
fi
if docker compose exec -T green-client curl -sk --connect-timeout 4 -o /dev/null "https://$BLUE_IP:8443/health" 2>/dev/null; then
    fail "green zone can reach blue 8443 directly"
fi
pass "green zone has no DNS name or route to the blue core"

CODE=$(docker run --rm --network sfss-inbound-test_blue --entrypoint curl \
    curlimages/curl:8.11.1 -sk -o /dev/null -w '%{http_code}' \
    --connect-timeout 4 https://blue-in-sfss.internal:8443/health 2>/dev/null || true)
[ "$CODE" = 400 ] || fail "blue core reachable without gateway mTLS (HTTP $CODE)"
pass "blue 8443 refuses clients without a gateway mTLS certificate (HTTP $CODE)"

echo
echo "ALL CHECKS PASSED"
echo "  in-zone portals: green=$GREEN red=$RED admin=$ADMIN (trust anchor: tls/edge-ca.pem)"
echo "  browser access from Windows host: https://127.0.0.1:8443 (green) / :8444 (red) / :8445 (admin)"
echo "  accounts: admin/admin123 (mgmt)  alice/alice123 (green uploader + red receiver)"

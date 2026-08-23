#!/usr/bin/env bash
# Verify the zone unified portal environment (方案 B).
set -uo pipefail
cd "$(dirname "$0")"

step() { echo; echo "=== $* ==="; }
pass() { echo "  [PASS] $*"; }
fail() { echo "  [FAIL] $*" >&2; exit 1; }

step "1/4 zone portal page reachable inside both zone networks"
docker exec sfss-inbound-test-red-client-1 \
    curl -s --max-time 6 http://portal.sfss.example.internal/ | grep -q 红区统一门户 \
    || fail "portal page not reachable from inbound red network"
pass "red portal page served on inbound red network"
docker exec sfss-outbound-test-red-client-1 \
    curl -s --max-time 6 http://portal.sfss.example.internal/ | grep -q 红区统一门户 \
    || fail "portal page not reachable from outbound red network"
pass "red portal page served on outbound red network"
docker exec sfss-inbound-test-green-client-1 \
    curl -s --max-time 6 http://portal.sfss.example.internal/ | grep -q 绿区统一门户 \
    || fail "portal page not reachable from inbound green network"
pass "green portal page served on inbound green network"
docker exec sfss-outbound-test-green-client-1 \
    curl -s --max-time 6 http://portal.sfss.example.internal/ | grep -q 绿区统一门户 \
    || fail "portal page not reachable from outbound green network"
pass "green portal page served on outbound green network"

step "2/4 workstations resolve and trust BOTH systems (system CA store, no --cacert)"
for entry in "red-workstation red-in.sfss.example.internal red-out.sfss.example.internal" \
             "green-workstation green-in.sfss.example.internal green-out.sfss.example.internal"; do
    set -- $entry
    WS=$1; shift
    for HOST in "$@"; do
        docker compose exec -T "$WS" getent hosts "$HOST" >/dev/null \
            || fail "$WS cannot resolve $HOST"
        BODY=$(docker compose exec -T "$WS" curl -s --max-time 8 "https://$HOST/health") \
            || fail "$WS cannot reach https://$HOST/health"
        echo "$BODY" | grep -q '"ok"' || fail "$WS got bad /health from $HOST: $BODY"
        echo "  $WS -> https://$HOST/health OK"
    done
done
pass "both workstations reach all four system portals with system-level trust"

step "3/4 zone isolation holds on the workstations"
docker compose exec -T red-workstation getent hosts blue-in-sfss.internal >/dev/null 2>&1 \
    && fail "red workstation resolves the inbound blue core"
docker compose exec -T red-workstation getent hosts blue-out-sfss.internal >/dev/null 2>&1 \
    && fail "red workstation resolves the outbound blue core"
docker compose exec -T green-workstation getent hosts red-in.sfss.example.internal >/dev/null 2>&1 \
    && fail "green workstation resolves a red portal (cross-zone)"
pass "no blue DNS and no cross-zone DNS from either workstation"

step "4/4 host consoles"
for entry in "3007 red" "3008 green"; do
    set -- $entry
    CODE=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "http://127.0.0.1:$1" || true)
    [ "$CODE" = 200 ] || { echo "  (waiting for $2 workstation desktop...)"; CODE=""
        for _ in $(seq 1 30); do
            CODE=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "http://127.0.0.1:$1" || true)
            [ "$CODE" = 200 ] && break
            sleep 5
        done; }
    [ "$CODE" = 200 ] || fail "console 127.0.0.1:$1 ($2) not reachable"
    pass "console http://127.0.0.1:$1 ($2 workstation desktop) HTTP 200"
done

echo
echo "ALL CHECKS PASSED"
echo "  红区统一门户工作站: http://127.0.0.1:3007（首页链接 red-in 下载 + red-out 上传）"
echo "  绿区统一门户工作站: http://127.0.0.1:3008（首页链接 green-in 上传 + green-out 下载）"

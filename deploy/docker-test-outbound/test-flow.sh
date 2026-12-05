#!/usr/bin/env bash
# End-to-end drill for the SFSS outbound-system docker test environment.
#
# Red-zone multipart upload -> blue isolation -> real ClamAV scan ->
# content classification -> local approval through the management gateway ->
# released-green buffer -> green-zone download, executed by in-zone client
# containers through the mTLS zone gateways, plus EICAR rejection and
# cross-zone negative checks.
set -euo pipefail
cd "$(dirname "$0")"

CA=/etc/sfss/tls/edge-ca.pem
RED=https://red-out.sfss.example.internal
GREEN=https://green-out.sfss.example.internal
ADMIN=https://admin-out.sfss.example.internal
STAGE=.test-stage

rcurl() { docker compose exec -T red-client    curl -sS --cacert "$CA" "$@"; }
gcurl() { docker compose exec -T green-client  curl -sS --cacert "$CA" "$@"; }
acurl() { docker compose exec -T admin-client  curl -sS --cacert "$CA" "$@"; }

jget() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)" 2>/dev/null || echo ""; }

step() { echo; echo "=== $* ==="; }
pass() { echo "  [PASS] $*"; }
fail() { echo "  [FAIL] $*" >&2; exit 1; }

rm -rf "$STAGE"; mkdir -p "$STAGE"

step "0/10 waiting for gateways and ClamAV-backed readiness (first CVDB download can take minutes)"
for pair in "red-client $RED" "green-client $GREEN" "admin-client $ADMIN"; do
    set -- $pair
    ok=""
    for _ in $(seq 1 60); do
        docker compose exec -T "$1" curl -s --cacert "$CA" -o /dev/null -w '%{http_code}' "$2/health" 2>/dev/null | grep -qx 200 && { ok=yes; break; }
        sleep 2
    done
    [ "$ok" = yes ] || fail "$2 not healthy"
done
pass "red/green/admin gateways healthy from inside their zone networks"
ready=""
for _ in $(seq 1 120); do
    code=$(acurl -o /tmp/ready.json -w '%{http_code}' "$ADMIN/ready" 2>/dev/null || true)
    [ "$code" = 200 ] && { ready=yes; break; }
    sleep 5
done
[ "$ready" = yes ] || fail "core /ready never reached 200"
docker compose cp admin-client:/tmp/ready.json "$STAGE/ready.json" >/dev/null 2>&1 || true
grep -q '"clamav"' "$STAGE/ready.json" || fail "ready payload missing clamav marker"
MODE=$(jget "d['deployment_mode']" < "$STAGE/ready.json")
[ "$MODE" = outbound ] || fail "deployment_mode=$MODE (expected outbound)"
pass "core ready, deployment_mode=outbound, scanner: $(jget "d['scanners'][0]['name'] + '=' + d['scanners'][0]['status']" < "$STAGE/ready.json")"

step "1/10 management plane: enable outbound policy + red-zone source-IP policy"
acurl -X POST "$ADMIN/v1/auth/login" -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"admin123"}' > "$STAGE/admin-login.json"
ADMIN_TOKEN=$(jget "d['token']" < "$STAGE/admin-login.json")
[ -n "${ADMIN_TOKEN:-}" ] || { cat "$STAGE/admin-login.json"; fail "admin login failed"; }
acurl -X PUT "$ADMIN/v1/admin/outbound-policy" \
    -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
    -d '{"enabled":true,"approval_provider":"local","approval_timeout_hours":24,"download_ttl_hours":24,"allowed_classifications":["GDS","FPGA_BITFILE","GENERAL"]}' \
    > "$STAGE/policy.json"
grep -q '"enabled": *\(true\|1\)' "$STAGE/policy.json" || { cat "$STAGE/policy.json"; fail "outbound policy enable failed"; }
acurl -X PUT "$ADMIN/v1/admin/network-policy" \
    -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
    -d '{"outbound_upload_cidrs":["10.10.30.0/24","10.1.21.1/32","127.0.0.1/32","::1/128"]}' \
    > "$STAGE/netpolicy.json"
grep -q '10.10.30.0/24' "$STAGE/netpolicy.json" || { cat "$STAGE/netpolicy.json"; fail "network policy update failed"; }
pass "outbound policy enabled (local approval) and red client subnet allowed"

step "2/10 red zone: alice login + outbound multipart upload session"
rcurl -X POST "$RED/v1/auth/login" -H 'Content-Type: application/json' \
    -d '{"username":"alice","password":"alice123"}' > "$STAGE/red-login.json"
RED_TOKEN=$(jget "d['token']" < "$STAGE/red-login.json")
[ -n "${RED_TOKEN:-}" ] || { cat "$STAGE/red-login.json"; fail "red login failed"; }
[ "$(jget "d['session_zone']" < "$STAGE/red-login.json")" = red ] || fail "red session not bound to red entrance"

FILE="$STAGE/gds-export.txt"
python3 - "$FILE" <<'PY'
import sys
with open(sys.argv[1], "wb") as handle:
    handle.write(b"SFSS outbound drill release\n" * 262144)  # ~6.75 MB -> 7 parts at 1 MiB
PY
TOTAL=$(stat -c %s "$FILE")
SHA=$(sha256sum "$FILE" | cut -d' ' -f1)

rcurl -X POST "$RED/v1/uploads" \
    -H "Authorization: Bearer $RED_TOKEN" -H 'Content-Type: application/json' \
    -d "{\"direction\":\"outbound\",\"filename\":\"gds-export.txt\",\"total_size\":$TOTAL,\"expected_sha256\":\"$SHA\",\"purpose\":\"交付客户X的出片数据，对应工单#2026-089\"}" \
    > "$STAGE/session.json"
UPLOAD_ID=$(jget "d['id']" < "$STAGE/session.json")
CHUNK=$(jget "d['chunk_size']" < "$STAGE/session.json")
[ -n "${UPLOAD_ID:-}" ] || { cat "$STAGE/session.json"; fail "upload session creation failed"; }
[ "$(jget "d['purpose']" < "$STAGE/session.json")" = "交付客户X的出片数据，对应工单#2026-089" ] \
    || fail "purpose not echoed back on session creation"
PASS_COUNT=$(( (TOTAL + CHUNK - 1) / CHUNK ))
pass "session $UPLOAD_ID created with declared purpose (chunk=$CHUNK, parts=$PASS_COUNT)"

step "3/10 red zone: upload $PASS_COUNT parts with per-part SHA-256"
PART=1
OFFSET=0
while [ "$OFFSET" -lt "$TOTAL" ]; do
    SIZE=$(( TOTAL - OFFSET )); [ "$SIZE" -gt "$CHUNK" ] && SIZE=$CHUNK
    dd if="$FILE" of="$STAGE/part-$PART" bs=1024 skip=$((OFFSET / 1024)) count=$(( (SIZE + 1023) / 1024 )) 2>/dev/null
    truncate -s "$SIZE" "$STAGE/part-$PART"
    PART_SHA=$(sha256sum "$STAGE/part-$PART" | cut -d' ' -f1)
    docker compose cp "$STAGE/part-$PART" red-client:/tmp/part-$PART >/dev/null 2>&1
    CODE=$(rcurl -X PUT "$RED/v1/uploads/$UPLOAD_ID/parts/$PART" \
        -H "Authorization: Bearer $RED_TOKEN" -H "X-Part-SHA256: $PART_SHA" \
        --data-binary "@/tmp/part-$PART" -o /tmp/part.resp -w '%{http_code}')
    [ "$CODE" = 200 ] || { docker compose exec -T red-client cat /tmp/part.resp 2>/dev/null; fail "part $PART upload returned $CODE"; }
    echo "  part $PART ($SIZE bytes) accepted"
    OFFSET=$((OFFSET + SIZE)); PART=$((PART + 1))
done
rcurl -X POST "$RED/v1/uploads/$UPLOAD_ID/complete" \
    -H "Authorization: Bearer $RED_TOKEN" > "$STAGE/complete.json"
TRANSFER_ID=$(jget "d['id']" < "$STAGE/complete.json")
[ -n "${TRANSFER_ID:-}" ] || { cat "$STAGE/complete.json"; fail "upload completion failed"; }
pass "transfer $TRANSFER_ID assembled and queued for scanning"

step "4/10 blue zone: wait for ClamAV scan + classification -> pending_approval"
STATE=""
for _ in $(seq 1 60); do
    rcurl "$RED/v1/outbound" -H "Authorization: Bearer $RED_TOKEN" > "$STAGE/transfer-list.json"
    STATE=$(python3 - "$TRANSFER_ID" "$STAGE/transfer-list.json" <<'PY'
import json,sys
rows = json.load(open(sys.argv[2]))["transfers"]
row = next((r for r in rows if r["id"] == sys.argv[1]), None)
print(row["state"] if row else "")
PY
)
    case "$STATE" in pending_approval|approval_rejected|quarantined|rejected) break;; esac
    sleep 2
done
[ "$STATE" = pending_approval ] || { cat "$STAGE/transfer-list.json"; fail "transfer ended in state=$STATE (expected pending_approval)"; }
CLASS=$(python3 - "$TRANSFER_ID" "$STAGE/transfer-list.json" <<'PY'
import json,sys
rows = json.load(open(sys.argv[2]))["transfers"]
print(next(r for r in rows if r["id"] == sys.argv[1])["classification"])
PY
)
[ "$CLASS" = GENERAL ] || fail "classification=$CLASS (expected GENERAL)"
pass "clean transfer classified GENERAL and awaiting approval"

step "5/10 approval evidence: declared purpose + bounded content preview"
acurl "$ADMIN/v1/admin/outbound/$TRANSFER_ID/preview" -H "Authorization: Bearer $ADMIN_TOKEN" > "$STAGE/preview.json"
python3 - "$TRANSFER_ID" "$SHA" "$STAGE/preview.json" <<'PY' || { cat "$STAGE/preview.json"; fail "preview evidence incomplete"; }
import json,sys
p = json.load(open(sys.argv[3]))
assert p["id"] == sys.argv[1], p
assert p["hash_commitment"] == "matched", p["hash_commitment"]
assert p["purpose"] == "交付客户X的出片数据，对应工单#2026-089", p["purpose"]
assert p["kind"] == "text" and "SFSS outbound drill release" in p["preview"], p["kind"]
assert p["sha256"] == sys.argv[2]
PY
CODE=$(rcurl -o /dev/null -w '%{http_code}' "$RED/v1/admin/outbound/$TRANSFER_ID/preview" \
    -H "Authorization: Bearer $RED_TOKEN" || true)
[ "$CODE" = 404 ] || fail "preview reachable through the red gateway (HTTP $CODE)"
pass "preview shows purpose/hash-commitment/text evidence; no preview route at the red edge (404)"

step "6/10 management plane: platform admin approves the release"
acurl -X POST "$ADMIN/v1/outbound/$TRANSFER_ID/decision" \
    -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
    -d '{"approved":true,"comment":"批准外发（测试演练）"}' > "$STAGE/decision.json"
STATE=$(jget "d['state']" < "$STAGE/decision.json")
[ "$STATE" = released_to_green ] || { cat "$STAGE/decision.json"; fail "approval did not release (state=$STATE)"; }
pass "approval applied, transfer released_to_green"

step "7/10 green zone: alice login + download of the approved release"
gcurl -X POST "$GREEN/v1/auth/login" -H 'Content-Type: application/json' \
    -d '{"username":"alice","password":"alice123"}' > "$STAGE/green-login.json"
GREEN_TOKEN=$(jget "d['token']" < "$STAGE/green-login.json")
[ -n "${GREEN_TOKEN:-}" ] || { cat "$STAGE/green-login.json"; fail "green login failed"; }
[ "$(jget "d['session_zone']" < "$STAGE/green-login.json")" = green ] || fail "green session not bound to green entrance"
gcurl "$GREEN/v1/outbound" -H "Authorization: Bearer $GREEN_TOKEN" > "$STAGE/green-list.json"
python3 - "$TRANSFER_ID" "$STAGE/green-list.json" <<'PY' || fail "approved release not visible on green side"
import json,sys
rows = json.load(open(sys.argv[2]))["transfers"]
assert any(r["id"] == sys.argv[1] and r["state"] == "released_to_green" for r in rows), rows
PY
gcurl "$GREEN/v1/outbound/$TRANSFER_ID/download" -H "Authorization: Bearer $GREEN_TOKEN" -o /tmp/downloaded.bin
docker compose cp green-client:/tmp/downloaded.bin "$STAGE/downloaded.bin" >/dev/null
GOT=$(sha256sum "$STAGE/downloaded.bin" | cut -d' ' -f1)
[ "$GOT" = "$SHA" ] || fail "downloaded SHA-256 mismatch ($GOT != $SHA)"
pass "download verified: sha256 matches, $(stat -c %s "$STAGE/downloaded.bin") bytes"

step "8/10 malware drill: EICAR outbound upload must be rejected by ClamAV"
printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$STAGE/eicar.txt"
E_TOTAL=$(stat -c %s "$STAGE/eicar.txt")
E_SHA=$(sha256sum "$STAGE/eicar.txt" | cut -d' ' -f1)
docker compose cp "$STAGE/eicar.txt" red-client:/tmp/eicar.txt >/dev/null 2>&1
rcurl -X POST "$RED/v1/uploads" \
    -H "Authorization: Bearer $RED_TOKEN" -H 'Content-Type: application/json' \
    -d "{\"direction\":\"outbound\",\"filename\":\"eicar.txt\",\"total_size\":$E_TOTAL,\"expected_sha256\":\"$E_SHA\"}" \
    > "$STAGE/eicar-session.json"
E_UPLOAD=$(jget "d['id']" < "$STAGE/eicar-session.json")
rcurl -X PUT "$RED/v1/uploads/$E_UPLOAD/parts/1" \
    -H "Authorization: Bearer $RED_TOKEN" -H "X-Part-SHA256: $E_SHA" \
    --data-binary "@/tmp/eicar.txt" -o /dev/null
rcurl -X POST "$RED/v1/uploads/$E_UPLOAD/complete" \
    -H "Authorization: Bearer $RED_TOKEN" > "$STAGE/eicar-complete.json"
E_ID=$(jget "d['id']" < "$STAGE/eicar-complete.json")
E_STATE=""
for _ in $(seq 1 60); do
    rcurl "$RED/v1/outbound" -H "Authorization: Bearer $RED_TOKEN" > "$STAGE/eicar-list.json"
    E_STATE=$(python3 - "$E_ID" "$STAGE/eicar-list.json" <<'PY'
import json,sys
rows = json.load(open(sys.argv[2]))["transfers"]
row = next((r for r in rows if r["id"] == sys.argv[1]), None)
print(row["state"] if row else "")
PY
)
    case "$E_STATE" in rejected|quarantined|pending_approval) break;; esac
    sleep 2
done
case "$E_STATE" in
    rejected|quarantined) ;;
    *) cat "$STAGE/eicar-list.json"; fail "EICAR transfer state=$E_STATE (expected rejected or quarantined)" ;;
esac
pass "EICAR correctly fail-closed by real ClamAV (state=$E_STATE)"

step "9/10 negative checks: approval-plane and zone separation"
CODE=$(gcurl -o /dev/null -w '%{http_code}' "$GREEN/v1/me" -H "Authorization: Bearer $RED_TOKEN" || true)
[ "$CODE" = 401 ] || fail "red session usable on green entrance (HTTP $CODE)"
pass "red-entrance session rejected at green entrance (401)"

# The decision route exists at both zone gateways for the in-platform workflow (its approvers are domain
# users working in the zone portals). Local-provider approvals are still management-plane only: the core refuses them here.
CODE=$(rcurl -o /dev/null -w '%{http_code}' -X POST "$RED/v1/outbound/$TRANSFER_ID/decision" \
    -H "Authorization: Bearer $RED_TOKEN" -H 'Content-Type: application/json' \
    -d '{"approved":true,"comment":"x"}' || true)
[ "$CODE" = 403 ] || fail "a local-provider approval was accepted through the red gateway (HTTP $CODE)"
pass "local-provider approvals are refused by the core at the red portal (403)"

CODE=$(gcurl -o /dev/null -w '%{http_code}' -X POST "$GREEN/v1/outbound/$TRANSFER_ID/decision" \
    -H "Authorization: Bearer $GREEN_TOKEN" -H 'Content-Type: application/json' \
    -d '{"approved":true,"comment":"x"}' || true)
[ "$CODE" = 403 ] || fail "a local-provider approval was accepted through the green gateway (HTTP $CODE)"
pass "local-provider approvals are refused by the core at the green portal (403)"

CODE=$(gcurl -o /dev/null -w '%{http_code}' -X POST "$GREEN/v1/uploads" \
    -H "Authorization: Bearer $GREEN_TOKEN" -H 'Content-Type: application/json' \
    -d '{"direction":"outbound","filename":"x","total_size":1}' || true)
[ "$CODE" = 404 ] || fail "green gateway exposes an upload route (HTTP $CODE)"
pass "no upload route on the green gateway (404 at the edge)"

ALICE_MGMT=$(acurl -X POST "$ADMIN/v1/auth/login" -H 'Content-Type: application/json' \
    -d '{"username":"alice","password":"alice123"}' | jget "d['token']")
CODE=$(acurl -o /dev/null -w '%{http_code}' -X POST "$ADMIN/v1/outbound/$E_ID/decision" \
    -H "Authorization: Bearer $ALICE_MGMT" -H 'Content-Type: application/json' \
    -d '{"approved":true,"comment":"x"}' || true)
[ "$CODE" = 403 ] || [ "$CODE" = 409 ] || fail "non-approver could decide a transfer (HTTP $CODE)"
pass "non-approver cannot approve even through the management gateway ($CODE)"

CODE=$(docker run --rm --network sfss-outbound-test_blue --entrypoint curl \
    curlimages/curl:8.11.1 -sk -o /dev/null -w '%{http_code}' \
    --connect-timeout 4 https://blue-out-sfss.internal:8443/health 2>/dev/null || true)
[ "$CODE" = 400 ] || fail "blue core reachable without gateway mTLS (HTTP $CODE)"
pass "blue 8443 refuses clients without a gateway mTLS certificate (HTTP $CODE)"

step "10/10 platform approval workflow: configured by the admin, decided by a designated approver in the zone portals"
acurl -X PUT "$ADMIN/v1/admin/approval-workflow" \
    -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
    -d '{"enabled":true,"name":"外发审批","remind_after_minutes":0,"remind_repeat_minutes":0,"levels":[{"name":"部门主管","approvers":["reader"]}],"email":{"notify":false,"host":"","port":587,"security":"starttls","username":"","sender":"","portal_url":""}}' \
    > "$STAGE/workflow.json"
grep -q '"enabled": *true' "$STAGE/workflow.json" || { cat "$STAGE/workflow.json"; fail "approval workflow was not saved"; }
acurl -X PUT "$ADMIN/v1/admin/outbound-policy" \
    -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
    -d '{"enabled":true,"approval_provider":"workflow","approval_timeout_hours":24,"download_ttl_hours":24,"allowed_classifications":["GDS","FPGA_BITFILE","GENERAL"]}' \
    > "$STAGE/policy-workflow.json"
grep -q '"approval_provider": *"workflow"' "$STAGE/policy-workflow.json" \
    || { cat "$STAGE/policy-workflow.json"; fail "outbound policy did not accept the workflow provider"; }
pass "admin saved a one-level workflow (approver: reader) and switched outbound approval to it"

printf 'SFSS outbound workflow drill release\n' > "$STAGE/flow.txt"
F_TOTAL=$(stat -c %s "$STAGE/flow.txt")
F_SHA=$(sha256sum "$STAGE/flow.txt" | cut -d' ' -f1)
docker compose cp "$STAGE/flow.txt" red-client:/tmp/flow.txt >/dev/null 2>&1
rcurl -X POST "$RED/v1/uploads" \
    -H "Authorization: Bearer $RED_TOKEN" -H 'Content-Type: application/json' \
    -d "{\"direction\":\"outbound\",\"filename\":\"workflow-release.txt\",\"total_size\":$F_TOTAL,\"expected_sha256\":\"$F_SHA\",\"purpose\":\"平台内审批流程演练\"}" \
    > "$STAGE/flow-session.json"
F_UPLOAD=$(jget "d['id']" < "$STAGE/flow-session.json")
[ -n "${F_UPLOAD:-}" ] || { cat "$STAGE/flow-session.json"; fail "workflow drill: upload session failed"; }
rcurl -X PUT "$RED/v1/uploads/$F_UPLOAD/parts/1" \
    -H "Authorization: Bearer $RED_TOKEN" -H "X-Part-SHA256: $F_SHA" \
    --data-binary "@/tmp/flow.txt" -o /dev/null
rcurl -X POST "$RED/v1/uploads/$F_UPLOAD/complete" \
    -H "Authorization: Bearer $RED_TOKEN" > "$STAGE/flow-complete.json"
F_ID=$(jget "d['id']" < "$STAGE/flow-complete.json")
[ -n "${F_ID:-}" ] || { cat "$STAGE/flow-complete.json"; fail "workflow drill: upload completion failed"; }
F_STATE=""
for _ in $(seq 1 60); do
    rcurl "$RED/v1/outbound" -H "Authorization: Bearer $RED_TOKEN" > "$STAGE/flow-list.json"
    F_STATE=$(python3 - "$F_ID" "$STAGE/flow-list.json" <<'PY'
import json,sys
rows = json.load(open(sys.argv[2]))["transfers"]
row = next((r for r in rows if r["id"] == sys.argv[1]), None)
print(row["state"] if row else "")
PY
)
    case "$F_STATE" in pending_approval|quarantined|rejected) break;; esac
    sleep 2
done
[ "$F_STATE" = pending_approval ] || { cat "$STAGE/flow-list.json"; fail "workflow drill: transfer state=$F_STATE (expected pending_approval)"; }

READER_TOKEN=$(rcurl -X POST "$RED/v1/auth/login" -H 'Content-Type: application/json' \
    -d '{"username":"reader","password":"reader123"}' | jget "d['token']")
[ -n "${READER_TOKEN:-}" ] || fail "workflow drill: reader could not sign in at the red portal"
rcurl "$RED/v1/approvals/pending" -H "Authorization: Bearer $READER_TOKEN" > "$STAGE/flow-todo.json"
python3 - "$F_ID" "$STAGE/flow-todo.json" <<'PY' || { cat "$STAGE/flow-todo.json"; fail "the approver's to-do list did not come through the red gateway"; }
import json,sys
rows = json.load(open(sys.argv[2]))["requests"]
assert [r["id"] for r in rows] == [sys.argv[1]], rows
assert rows[0]["current_level"] == 1 and rows[0]["approvers"] == ["reader"] and rows[0]["uploader"] == "alice", rows[0]
PY
CODE=$(rcurl -o /dev/null -w '%{http_code}' -X POST "$RED/v1/outbound/$F_ID/decision" \
    -H "Authorization: Bearer $RED_TOKEN" -H 'Content-Type: application/json' \
    -d '{"approved":true,"comment":"self-approval"}' || true)
[ "$CODE" = 403 ] || fail "the applicant could approve their own request (HTTP $CODE)"
rcurl -X POST "$RED/v1/outbound/$F_ID/decision" \
    -H "Authorization: Bearer $READER_TOKEN" -H 'Content-Type: application/json' \
    -d '{"approved":true,"comment":"批准（平台内审批流程演练）"}' > "$STAGE/flow-decision.json"
STATE=$(jget "d['state']" < "$STAGE/flow-decision.json")
[ "$STATE" = released_to_green ] || { cat "$STAGE/flow-decision.json"; fail "workflow approval did not release (state=$STATE)"; }
pass "the designated approver saw the request at the red portal and approved it; the applicant could not (403)"

# alice is not an approver, so her list is empty; what matters is that the green gateway routes the path (200, not 404).
CODE=$(gcurl -o /dev/null -w '%{http_code}' "$GREEN/v1/approvals/pending" -H "Authorization: Bearer $GREEN_TOKEN" || true)
[ "$CODE" = 200 ] || fail "the to-do list is not reachable through the green gateway (HTTP $CODE)"
CODE=$(rcurl -o /dev/null -w '%{http_code}' "$RED/v1/admin/approval-workflow" -H "Authorization: Bearer $READER_TOKEN" || true)
[ "$CODE" = 404 ] || fail "the red gateway routes a management path (HTTP $CODE)"
pass "to-do list reachable through the green gateway; management paths stay closed at the zone gateways (404)"

acurl -X PUT "$ADMIN/v1/admin/outbound-policy" \
    -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
    -d '{"enabled":true,"approval_provider":"local","approval_timeout_hours":24,"download_ttl_hours":24,"allowed_classifications":["GDS","FPGA_BITFILE","GENERAL"]}' \
    > "$STAGE/policy-restored.json"
grep -q '"approval_provider": *"local"' "$STAGE/policy-restored.json" || fail "outbound approval was not restored to the local provider"
pass "outbound approval restored to the local provider (the drill stays re-runnable)"

echo
echo "ALL CHECKS PASSED"
echo "  in-zone portals: red=$RED green=$GREEN admin=$ADMIN (trust anchor: tls/edge-ca.pem)"
echo "  browser workstations: http://127.0.0.1:3004 (red upload) / 3005 (green download) / 3006 (admin approval)"
echo "  accounts: admin/admin123 (approver)  alice/alice123 (red uploader + green receiver)"
echo "  note: test approval uses the development-only local provider; production"
echo "        requires the WeCom relay - see deploy/production/OUTBOUND.md"

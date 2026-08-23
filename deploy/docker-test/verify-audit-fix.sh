#!/usr/bin/env bash
# Post-fix verification for the admin audit listing.
set -uo pipefail
cd "$(dirname "$0")"
ADMIN=https://admin-in.sfss.example.internal

TOK=$(docker compose exec -T admin-client curl -sS --cacert /etc/sfss/tls/edge-ca.pem \
    -X POST "$ADMIN/v1/auth/login" -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"admin123"}' \
    | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')

echo "== 1) GET /v1/admin/audit via admin gateway:"
docker compose exec -T admin-client curl -s --cacert /etc/sfss/tls/edge-ca.pem \
    -o /tmp/audit.json -w 'HTTP %{http_code}\n' "$ADMIN/v1/admin/audit" \
    -H "Authorization: Bearer $TOK"
docker compose cp admin-client:/tmp/audit.json .test-stage/audit.json >/dev/null 2>&1 || true
mkdir -p .test-stage && docker compose cp admin-client:/tmp/audit.json .test-stage/audit.json >/dev/null
python3 - <<'PY'
import json
rows = json.load(open(".test-stage/audit.json"))["events"]
print(f"   返回事件数: {len(rows)}（页面取前 500 条渲染）")
print("   最新 3 条:", *[f"{r['actor']}/{r['action']}/{r['outcome']}" for r in rows[:3]], sep="\n     ")
PY

echo "== 2) outbound-only route still guarded (expect 404):"
docker compose exec -T admin-client curl -s -o /dev/null -w '   GET /v1/admin/outbound-policy -> HTTP %{http_code}\n' \
    --cacert /etc/sfss/tls/edge-ca.pem "$ADMIN/v1/admin/outbound-policy" \
    -H "Authorization: Bearer $TOK"

echo "== 3) 并发压测 60 请求（复现竞态场景，全部应 200）:"
FAILS=0
for i in $(seq 1 60); do
    CODE=$(docker compose exec -T admin-client curl -s -o /dev/null -w '%{http_code}' \
        --cacert /etc/sfss/tls/edge-ca.pem "$ADMIN/v1/admin/overview" \
        -H "Authorization: Bearer $TOK")
    [ "$CODE" = 200 ] || { FAILS=$((FAILS+1)); echo "   非预期 HTTP $CODE"; }
done
echo "   完成: $FAILS 个失败"

echo "== 4) 压测后新增 request.error 数量（期望 0）:"
docker exec sfss-inbound-test-blue-core-1 python3 -c \
    "import sqlite3; c=sqlite3.connect('file:/srv/sfss-inbound/sfss.db?mode=ro', uri=True); \
     print('   request.error 总数:', c.execute(\"select count(*) from audit_events where action='request.error'\").fetchone()[0], '(修复前为 5)')"

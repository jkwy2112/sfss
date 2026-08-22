#!/usr/bin/env bash
set -uo pipefail
for p in 3001 3002 3003; do
    curl -s -o /dev/null -w "http://127.0.0.1:$p -> HTTP %{http_code}\n" --max-time 8 "http://127.0.0.1:$p" || echo "http://127.0.0.1:$p -> FAIL"
done
echo "--- in-container portal reachability (trust via /certs/edge-ca.pem):"
docker exec sfss-inbound-test-green-browser-1 curl -s --cacert /certs/edge-ca.pem https://green-in.sfss.example.internal/health && echo " <- green portal"
docker exec sfss-inbound-test-red-browser-1   curl -s --cacert /certs/edge-ca.pem https://red-in.sfss.example.internal/health && echo " <- red portal"
docker exec sfss-inbound-test-admin-browser-1 curl -s --cacert /certs/edge-ca.pem https://admin-in.sfss.example.internal/health && echo " <- admin portal"
echo "--- firefox policies + system CA:"
docker exec sfss-inbound-test-green-browser-1 cat /etc/firefox/policies/policies.json
docker exec sfss-inbound-test-green-browser-1 ls /etc/ssl/certs/ | grep -i sfss-edge

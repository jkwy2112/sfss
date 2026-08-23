#!/usr/bin/with-contenv bash
# LinuxServer custom container init: make this workstation trust the test
# edge CA and open its zone portal as the Firefox homepage/start page.
set -e
cp /certs/edge-ca.pem /usr/local/share/ca-certificates/sfss-edge-ca.crt
update-ca-certificates
mkdir -p /etc/firefox/policies
cat > /etc/firefox/policies/policies.json <<EOF
{"policies": {
  "security.enterprise_roots.enabled": true,
  "Homepage": {"URL": "${SFSS_PORTAL_URL}", "StartPage": "homepage"}
}}
EOF

#!/usr/bin/with-contenv bash
# Zone workstation init: trust BOTH test edge CAs (inbound + outbound systems)
# and open the static zone portal page as the Firefox homepage.
set -e
cp /certs-in/edge-ca.pem  /usr/local/share/ca-certificates/sfss-edge-inbound.crt
cp /certs-out/edge-ca.pem /usr/local/share/ca-certificates/sfss-edge-outbound.crt
update-ca-certificates
mkdir -p /etc/firefox/policies
cat > /etc/firefox/policies/policies.json <<EOF
{"policies": {
  "security.enterprise_roots.enabled": true,
  "Homepage": {"URL": "${SFSS_PORTAL_URL}", "StartPage": "homepage"}
}}
EOF

#!/usr/bin/env bash
# Generate the test PKI for the SFSS inbound-system docker test environment.
# File names and placements follow deploy/CERTS.md so the shipped nginx
# templates under deploy/nginx/ work unmodified:
#
#   blue CA          -> blue-ca.pem / blue-ca.crl.pem          (trusted by gateways)
#   zone gateway CA  -> zone-gateway-ca.pem / .crl.pem         (trusted by blue)
#   edge CA          -> edge-ca.pem                            (trusted by test clients)
#
# Never reuse any of this material outside the docker test environment.
set -euo pipefail
cd "$(dirname "$0")"

OUT=tls
WORK=.pki-work
rm -rf "$OUT" "$WORK"
mkdir -p "$OUT" "$WORK"
ROOT="$(pwd)"

gen_ca() { # $1 common-name  $2 output-file
    openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
        -subj "/CN=$1/O=SFSS-TEST" \
        -keyout "$WORK/$1.key" -out "$OUT/$2" 2>/dev/null
    : > "$WORK/$1.srl"
}

gen_crl() { # $1 ca-common-name  $2 output-file (empty CRL, long validity)
    local dir="$WORK/crl-$1"
    mkdir -p "$dir"
    : > "$dir/index.txt"
    echo 1000 > "$dir/crlnumber"
    cat > "$dir/ca.cnf" <<EOF
[ ca ]
default_ca = CA_default
[ CA_default ]
dir = $dir
database = $dir/index.txt
crlnumber = $dir/crlnumber
certificate = $ROOT/$OUT/$( [ "$1" = blue-ca ] && echo blue-ca.pem || echo zone-gateway-ca.pem )
private_key = $dir/../$1.key
default_md = sha256
default_crl_days = 3650
EOF
    openssl ca -config "$dir/ca.cnf" -gencrl -keyfile "$WORK/$1.key" \
        -cert "$OUT/$( [ "$1" = blue-ca ] && echo blue-ca.pem || echo zone-gateway-ca.pem )" \
        -out "$OUT/$2" 2>/dev/null
}

issue_cert() { # $1 ca-name  $2 subj-CN  $3 out-base  $4 extfile-content  $5 days
    openssl req -new -newkey rsa:2048 -nodes -sha256 \
        -subj "/CN=$2/O=SFSS-TEST" \
        -keyout "$OUT/$3-key.pem" -out "$WORK/$3.csr" 2>/dev/null
    printf '%s\n' "$4" > "$WORK/$3.ext"
    openssl x509 -req -sha256 -in "$WORK/$3.csr" \
        -CA "$OUT/$1.pem" -CAkey "$WORK/$1.key" -CAcreateserial \
        -days "$5" -extfile "$WORK/$3.ext" -out "$WORK/$3.crt" 2>/dev/null
    cat "$WORK/$3.crt" "$OUT/$1.pem" > "$OUT/$3-fullchain.pem"
    rm -f "$OUT/$3.pem"; mv "$WORK/$3.crt" "$OUT/$3.pem"
}

SERVER_EXT='basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth'
CLIENT_EXT='basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth'

# --- Three independent CAs (gateway CA and blue CA kept separate per CERTS.md)
gen_ca blue-ca            blue-ca.pem
gen_ca zone-gateway-ca    zone-gateway-ca.pem
gen_ca edge-ca            edge-ca.pem
gen_crl blue-ca           blue-ca.crl.pem
gen_crl zone-gateway-ca   zone-gateway-ca.crl.pem

# --- Blue core server certificate (SAN covers both SNI names of the split)
issue_cert blue-ca blue-in-sfss.internal blue \
    "subjectAltName=DNS:blue-in-sfss.internal,DNS:blue-out-sfss.internal
$SERVER_EXT" 825

# --- Zone gateway mTLS client certificates (CN is the security boundary)
issue_cert zone-gateway-ca sfss-green-gateway green-gateway-client "$CLIENT_EXT" 825
issue_cert zone-gateway-ca sfss-red-gateway   red-gateway-client   "$CLIENT_EXT" 825
issue_cert zone-gateway-ca sfss-admin-gateway admin-gateway-client "$CLIENT_EXT" 825

# --- Public edge certificates for the three gateways
issue_cert edge-ca green-in.sfss.example.internal green \
    "subjectAltName=DNS:green-in.sfss.example.internal
$SERVER_EXT" 825
issue_cert edge-ca red-in.sfss.example.internal red \
    "subjectAltName=DNS:red-in.sfss.example.internal
$SERVER_EXT" 825
issue_cert edge-ca admin-in.sfss.example.internal admin \
    "subjectAltName=DNS:admin-in.sfss.example.internal
$SERVER_EXT" 825

chmod 0644 "$OUT"/*.pem
find "$OUT" -name '*-key.pem' -exec chmod 0600 {} +
rm -rf "$WORK"
echo "[gen-certs] test PKI written to deploy/docker-test/tls/ (edge-ca.pem is the client trust anchor)"

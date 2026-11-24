#!/usr/bin/env bash
# Dry-run the env-generation pipeline of blue-install.sh against both example
# files (including the outbound approval rewrite), failing if any placeholder
# survives. SFSS_EXPECTED_CONFIG_SHA256 is intentionally left as a placeholder
# until initialize/config-fingerprint runs, so it is excluded here.
set -euo pipefail
echo "错误: LDAP 认证已移除（登录统一经 Keycloak SSO）。本脚本仍按 LDAPS 引导部署，已失效；待改造为 SSO 引导后方可使用。" >&2
exit 1
cd "$(dirname "$0")/../.."

OUT=$(mktemp)
trap 'rm -f "$OUT"' EXIT

base_transform() { # $1 mode  $2 yara(0/1)
    local mode=$1 yara=$2
    local SCANNERS="clamav"; local YARA_SHA_LINE=""
    [[ $yara -eq 1 ]] && { SCANNERS="clamav,yara"; YARA_SHA_LINE="SFSS_YARA_RULES_SHA256=deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"; }
    sed \
        -e "s#^SFSS_RELEASE_ID=.*#SFSS_RELEASE_ID=rel-2026.08.22-01#" \
        -e "s#^SFSS_EXPECTED_PYTHON_VERSION=.*#SFSS_EXPECTED_PYTHON_VERSION=3.12.3#" \
        -e "s#^SFSS_LDAP_URI=.*#SFSS_LDAP_URI=ldaps://ad.corp.example:636#" \
        -e "s#^SFSS_LDAP_BASE_DN=.*#SFSS_LDAP_BASE_DN=dc=corp,dc=example#" \
        -e "s#^SFSS_LDAP_USER_TEMPLATE=.*#SFSS_LDAP_USER_TEMPLATE=userPrincipalName={username},{base_dn}#" \
        -e "s#^SFSS_BOOTSTRAP_ADMINS=.*#SFSS_BOOTSTRAP_ADMINS=ops-admin@corp.example#" \
        -e "s#^SFSS_ADMIN_SOURCE_CIDRS=.*#SFSS_ADMIN_SOURCE_CIDRS=10.20.10.0/24#" \
        -e "s#^SFSS_LDAP_CA_FILE=.*#SFSS_LDAP_CA_FILE=/etc/sfss/pki/ldap-ca.pem#" \
        -e "s#^SFSS_LDAP_CA_SHA256=.*#SFSS_LDAP_CA_SHA256=cafe01cafe01cafe01cafe01cafe01cafe01cafe01cafe01cafe01cafe01cafe01cafe01#" \
        -e "s#^SFSS_MANIFEST_HMAC_KEY_FILE=.*#SFSS_MANIFEST_HMAC_KEY_FILE=/etc/sfss/secrets/manifest-hmac#" \
        -e "s#^SFSS_SCANNERS=.*#SFSS_SCANNERS=$SCANNERS#" \
        -e "s#^SFSS_YARA_RULES=.*#SFSS_YARA_RULES=/etc/sfss/rules/production.yar#" \
        "deploy/sfss-$mode.env.example" > "$OUT"
    if [[ -n "$YARA_SHA_LINE" ]]; then
        sed -i "s#^SFSS_YARA_RULES_SHA256=.*#$YARA_SHA_LINE#" "$OUT"
    else
        sed -i -e '/^SFSS_YARA_RULES=/d' -e '/^SFSS_YARA_RULES_SHA256=/d' \
               -e '/# SHA-256 of the reviewed immutable/,/# change control; startup/d' "$OUT"
    fi
}

approval_rewrite() { # 与 blue-install.sh 相同的 outbound 审批中继重写
    APPROVAL_LINES='SFSS_APPROVAL_RELAY_URL=https://relay.corp.example/v1/requests
SFSS_APPROVAL_RELAY_CA_FILE=/etc/sfss/pki/approval-relay-ca.pem
SFSS_APPROVAL_RELAY_CLIENT_CERT=/etc/sfss/pki/approval-relay-client.pem
SFSS_APPROVAL_RELAY_CLIENT_KEY=/etc/sfss/pki/approval-relay-client-key.pem
SFSS_APPROVAL_RELAY_CA_SHA256=ab32ab32ab32ab32ab32ab32ab32ab32ab32ab32ab32ab32ab32ab32ab32ab32
SFSS_APPROVAL_RELAY_CLIENT_CERT_SHA256=cd64cd64cd64cd64cd64cd64cd64cd64cd64cd64cd64cd64cd64cd64cd64
SFSS_APPROVAL_RELAY_SUBMIT_HMAC_KEY_FILE=/etc/sfss/secrets/approval-submit-hmac
SFSS_APPROVAL_RELAY_CALLBACK_HMAC_KEY_FILE=/etc/sfss/secrets/approval-callback-hmac' \
    python3 - "$OUT" <<'PY'
import sys
path = sys.argv[1]
import os
block = os.environ["APPROVAL_LINES"].strip().splitlines()
lines = open(path).read().splitlines()
drop = {"SFSS_APPROVAL_RELAY_URL", "SFSS_APPROVAL_RELAY_CA_FILE",
        "SFSS_APPROVAL_RELAY_CLIENT_CERT", "SFSS_APPROVAL_RELAY_CLIENT_KEY",
        "SFSS_APPROVAL_RELAY_CA_SHA256", "SFSS_APPROVAL_RELAY_CLIENT_CERT_SHA256",
        "SFSS_APPROVAL_RELAY_SUBMIT_HMAC_KEY_FILE", "SFSS_APPROVAL_RELAY_CALLBACK_HMAC_KEY_FILE"}
kept = [l for l in lines if l.split("=")[0] not in drop]
open(path, "w").write("\n".join(kept + block) + "\n")
PY
}

status=0
for mode in inbound outbound; do
    for yara in 0 1; do
        base_transform "$mode" "$yara"
        [[ "$mode" == outbound ]] && approval_rewrite
        if grep -v 'SFSS_EXPECTED_CONFIG_SHA256=' "$OUT" | grep -qE 'REPLACE_WITH|CHANGE-ME'; then
            echo "FAIL: mode=$mode yara=$yara 残留占位符:"
            grep -nE 'REPLACE_WITH|CHANGE-ME' "$OUT"
            status=1
        else
            echo "OK: mode=$mode yara=$yara（$(wc -l < "$OUT") 行，仅 EXPECTED_CONFIG_SHA256 待回填）"
        fi
    done
done
exit $status

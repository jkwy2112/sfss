#!/usr/bin/env bash
# All generated PKI, LDAP credentials, data and containers are isolated QA only.
set -euo pipefail
exec python3 "$(dirname "$0")/smoke-test/harness.py" "$@"

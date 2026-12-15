#!/usr/bin/env bash
# All generated PKI, credentials, data and containers are isolated QA only.
# The inbound fixture by default; --direction outbound runs the same stages against an outbound deployment.
set -euo pipefail
exec python3 "$(dirname "$0")/smoke-test/harness.py" "$@"

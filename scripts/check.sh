#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

PYTHONPATH="$repo_root/src${PYTHONPATH:+:$PYTHONPATH}" \
  python3 -W ignore::ResourceWarning -m unittest discover -s "$repo_root/tests" -q

python3 - "$repo_root" <<'PY'
from pathlib import Path
import sys

root = Path(sys.argv[1])
roots = (root / "src", root / "tests", root / "scripts")
files = sorted(path for base in roots if base.exists() for path in base.rglob("*.py"))
for path in files:
    compile(path.read_bytes(), str(path), "exec")
print(f"Python syntax: {len(files)} files OK")
PY

node --check "$repo_root/src/sfss/web/app.js"
printf '%s\n' 'JavaScript syntax: src/sfss/web/app.js OK'

node "$repo_root/tests/test_web_admin.js"

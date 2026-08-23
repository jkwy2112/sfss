#!/usr/bin/env bash
set -uo pipefail
for entry in "8446 https red-out gateway"   "8447 https green-out gateway" \
             "8448 https admin-out gateway" "3004 http red-browser console" \
             "3005 http green-browser console" "3006 http admin-browser console"; do
    set -- $entry
    curl -sk -o /dev/null -w "$4 127.0.0.1:$1 -> HTTP %{http_code}\n" --max-time 6 "$2://127.0.0.1:$1" \
        || echo "$4 127.0.0.1:$1 -> FAIL"
done

#!/usr/bin/env bash
# Runs a command; on failure repeats its error lines as one workflow annotation.
set -uo pipefail
log="$(mktemp)"
"$@" 2>&1 | tee "$log"
status=${PIPESTATUS[0]}
if [ "$status" -ne 0 ]; then
  body="$(grep -E 'error:|^FAIL' "$log" | head -60)"
  [ -n "$body" ] || body="$(tail -30 "$log")"
  body="${body//'%'/%25}"
  body="${body//$'\n'/%0A}"
  echo "::error::$body"
fi
exit "$status"

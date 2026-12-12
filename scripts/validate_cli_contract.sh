#!/usr/bin/env bash
set -Eeuo pipefail

# Safe, non-privileged CLI contract checks. These intentionally avoid starting
# services, mutating the host, or executing containment actions. Real service
# lifecycle validation remains the Ubuntu 24.04/systemd release gate.
ROOT="${SYSWATCH_ROOT:-$PWD}"
export SYSWATCH_ROOT="$ROOT"

launcher="$ROOT/bin/syswatch"
test -x "$launcher"

bash -n "$launcher"

help_out="$($launcher --help)"
for command_name in start stop restart status health dashboard open logs scan demo signal license crypto token version doctor uninstall help; do
  grep -Fq "  ${command_name} " <<<"$help_out"
done

[[ "$($launcher dashboard)" == "${SYSWATCH_URL:-http://127.0.0.1:8080}" ]]

version_out="$($launcher version)"
grep -Eq '^SYSWATCH (development build|[0-9]+\.[0-9]+\.[0-9]+)' <<<"$version_out"

# These diagnostics run without a started service on purpose (see header).
# On a systemd host with no installed unit they legitimately exit non-zero,
# so tolerate the exit code and assert on the printed contract instead.
doctor_out="$($launcher doctor 2>&1 || true)"
grep -Fq 'SYSWATCH doctor' <<<"$doctor_out"
grep -Fq 'service:' <<<"$doctor_out"

doctor_json="$("$launcher" doctor --json 2>/dev/null || true)"
python3 - "$doctor_json" <<'PY'
import json
import sys
report = json.loads(sys.argv[1])
assert report["diagnostic"] == "doctor"
assert report["read_only"] is True
assert "checks" in report and "critical_failures" in report
PY

status_out="$($launcher status 2>&1 || true)"
grep -Eq 'SYSWATCH: non-systemd container|Active:|Loaded:|could not be found|not-found|inactive' <<<"$status_out"

logs_out="$($launcher logs 2>&1 || true)"
grep -Eq 'SYSWATCH: non-systemd container|-- No entries --|No entries|^[A-Z][a-z]{2} ' <<<"$logs_out"

if "$launcher" __invalid__ >/dev/null 2>&1; then
  echo 'invalid command unexpectedly succeeded' >&2
  exit 1
fi

echo 'validated safe non-systemd CLI contract: help, dashboard, version, doctor, status, logs, and invalid-command handling'

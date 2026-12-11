#!/usr/bin/env bash
# SYSWATCH legacy response engine — REPORT-ONLY.
#
# Security fix (audit finding SW-2026-001): this script previously ran
# `sudo ufw deny from <ip>` for EVERY remote peer with an open socket
# (including the operator's own SSH session, DNS resolvers and update
# mirrors) and `kill -9` on any process whose command line matched a loose
# pattern such as "curl http". That was unauthorized, unbounded host
# mutation that bypassed SYSWATCH's containment authorization boundary
# (syswatch/agent/containment_authorization.py, containment_execution.py).
#
# The engine now only REPORTS candidate observations. It never blocks
# addresses, never signals processes, and never invokes sudo. Any future
# containment must go through the authorized plan/execution broker.

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo
echo "════ RESPONSE ENGINE (report-only) ════"

if command -v ss >/dev/null 2>&1; then
    peers=$(ss -Htun 2>/dev/null | awk '{print $6}' | sed -E 's/:[0-9]+$//; s/^\[//; s/\]$//' \
        | grep -Ev '^(127\.|::1$|\*$|0\.0\.0\.0$|$)' | sort -u | head -n 50)
    if [[ -n "$peers" ]]; then
        echo "Observed remote peers (no action taken):"
        printf '  %s\n' $peers
    fi
fi

# Report — never terminate — processes that match commonly abused patterns.
suspicious=$(ps -eo pid=,comm=,args= 2>/dev/null | grep -E "nc -l|bash -i" | grep -v grep | head -n 20 || true)
if [[ -n "$suspicious" ]]; then
    echo "Processes matching review patterns (no action taken):"
    printf '%s\n' "$suspicious" | cut -c1-200 | sed 's/^/  /'
fi

echo "Response cycle complete (report-only; no host state was changed)"

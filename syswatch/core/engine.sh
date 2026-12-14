#!/usr/bin/env bash
# SYSWATCH one-shot security scan engine.
#
# Runs the bounded scan steps once and exits. Each step is capped at
# SYSWATCH_MODULE_TIMEOUT seconds (default 15) so a slow, blocking, or
# interactive module can never stall the scan. The continuous live dashboard
# is excluded on purpose; it has its own interactive command path and would
# otherwise loop forever and hang the scan.

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STEP_TIMEOUT="${SYSWATCH_MODULE_TIMEOUT:-8}"

# run_step <script> [args...]: run one step, bounded, never aborting the scan.
run_step() {
    if command -v timeout >/dev/null 2>&1; then
        timeout "$STEP_TIMEOUT" bash "$@" || true
    else
        bash "$@" || true
    fi
}

echo
echo "SYSWATCH Engine Starting"

for module in "$BASE_DIR/modules/"*.sh
do
    [ "$(basename "$module")" = "live_dashboard.sh" ] && continue
    [ -x "$module" ] && run_step "$module"
done

echo
echo "All modules executed"
for module in "$BASE_DIR/modules/detection/"*.sh
do
    [ -x "$module" ] && run_step "$module"
done
run_step "$BASE_DIR/core/threat_engine.sh"
echo
echo "===== AGENT SYSTEM ====="

obs=$(run_step "$BASE_DIR/agents/observer_agent.sh")

cpu=$(echo "$obs" | grep CPU | cut -d: -f2)
mem=$(echo "$obs" | grep MEM | cut -d: -f2)
con=$(echo "$obs" | grep CONNECTIONS | cut -d: -f2)

cpu=${cpu:-0}
mem=${mem:-0}
con=${con:-0}

risk=$(run_step "$BASE_DIR/agents/analyzer_agent.sh" "$cpu" "$mem" "$con")

run_step "$BASE_DIR/agents/decision_agent.sh" "$risk"
run_step "$BASE_DIR/agents/response_agent.sh" "$risk"
echo
echo "════ ACTIVE DEFENSE ════"
run_step "$BASE_DIR/core/response_engine.sh"

echo
echo "════ THREAT INTELLIGENCE ════"
run_step "$BASE_DIR/core/threat_intel.sh"
echo
echo "════ ANOMALY DETECTION ════"
run_step "$BASE_DIR/modules/anomaly_detector.sh"

echo
echo "SYSWATCH scan complete"

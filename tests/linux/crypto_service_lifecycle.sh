#!/usr/bin/env bash
# Real systemd test (disposable Ubuntu 24.04 host): deb install -> opt-in crypto provider with state
# encryption -> signal bridge + service share encrypted state -> API token auth -> disable (fail closed)
# -> re-enable -> package removal cleans the drop-in but keeps keys and state.
#   sudo tests/linux/crypto_service_lifecycle.sh syswatch_X.Y.Z_amd64.deb
set -euo pipefail
DEB="$1"; ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
URL=http://127.0.0.1:8080
PASSED=0
pass() { PASSED=$((PASSED + 1)); echo "PASS: $*"; }
fail() { echo "FAIL: $*" >&2; journalctl -u syswatch.service -n 60 --no-pager >&2 || true; exit 1; }
cleanup() {
  dpkg --purge syswatch >/dev/null 2>&1 || true
  rm -rf /var/lib/syswatch /etc/syswatch /opt/syswatch-crypto /etc/systemd/system/syswatch.service.d
  userdel syswatch >/dev/null 2>&1 || true; groupdel syswatch >/dev/null 2>&1 || true
  systemctl daemon-reload || true
}
trap cleanup EXIT
healthy() { curl -fsS --max-time 2 "$URL/api/health" 2>/dev/null | grep -q '"agent": "online"'; }
restart() { systemctl reset-failed syswatch.service 2>/dev/null || true; systemctl restart syswatch.service; wait_health; }
wait_health() { for _ in $(seq 1 30); do healthy && return 0; sleep 1; done; fail "service not healthy"; }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {}, {'d': d}))" "$1"; }
agent_has() {
  local args=(-fsS)
  [[ -n "${2:-}" ]] && args+=(-H "Authorization: Bearer $2")
  curl "${args[@]}" "$URL/api/agent" | json "any(e['detail'] == '$1' for e in d['events'])"
}

cleanup
dpkg -i "$DEB" >/dev/null
wait_health
pass "deb installed; stdlib-only service healthy"
# Distro python3-cryptography (41.x on Ubuntu 24.04) may be importable but lacks ML-KEM/ML-DSA.
[[ "$(curl -fsS "$URL/api/crypto" | json "d['provider'].get('post_quantum_ready', False)")" == False ]] || fail "default service unexpectedly post-quantum ready"
pass "default Linux service has no post-quantum provider (system python3: $(curl -fsS "$URL/api/crypto" | json "d['provider'].get('library_version', 'none')"))"

bash "$ROOT/scripts/linux_crypto.sh" enable --state-encryption >/dev/null || fail "enable failed"
wait_health
PID="$(systemctl show -p MainPID --value syswatch.service)"
[[ "$(readlink -f /proc/$PID/exe)" == /opt/syswatch-crypto/venv/bin/python* || "$(tr '\0' ' ' < /proc/$PID/cmdline)" == /opt/syswatch-crypto/venv/bin/python* ]] || fail "service not using venv interpreter"
[[ "$(stat -c %U /proc/$PID)" == syswatch ]] || fail "service not running as syswatch"
[[ "$(systemctl show -p NoNewPrivileges --value syswatch.service)" == yes ]] || fail "sandbox weakened"
[[ "$(curl -fsS "$URL/api/crypto" | json "d['provider']['post_quantum_ready'] and d['state_encryption']")" == aes-256-gcm ]] || fail "crypto status"
pass "service runs as syswatch on the hash-pinned venv provider; sandbox unchanged; state encryption on"
[[ "$(stat -c '%U:%G %a' /etc/syswatch/keys)" == "root:syswatch 2750" ]] || fail "keys dir mode"
KEYFILE="$(ls /etc/syswatch/keys/material/*.key)"
[[ "$(stat -c '%U:%G %a' "$KEYFILE")" == "root:syswatch 640" ]] || fail "key file mode $(stat -c '%U:%G %a' "$KEYFILE")"
if runuser -u syswatch -- touch /etc/syswatch/keys/x 2>/dev/null; then fail "service account can write keys"; fi
pass "keys root-owned and group-readable; service account cannot write them"

syswatch signal NEW-PORT linux-marker-1 >/dev/null
head -c 4 /var/lib/syswatch/agent_state.json | grep -q SWE1 || fail "state not encrypted at rest"
if grep -q linux-marker-1 /var/lib/syswatch/agent_state.json; then fail "plaintext at rest"; fi
[[ "$(stat -c %U /var/lib/syswatch/agent_state.json)" == syswatch ]] || fail "state owned by root"
[[ "$(agent_has linux-marker-1)" == True ]] || fail "service cannot read bridge-written encrypted state"
restart
[[ "$(agent_has linux-marker-1)" == True ]] || fail "encrypted evidence lost on restart"
pass "sudo signal bridge writes encrypted state as syswatch; service reads it; survives restart"

syswatch token create /etc/syswatch/api.token --group >/dev/null
chgrp syswatch /etc/syswatch/api.token
printf '[Service]\nEnvironment=SYSWATCH_API_TOKEN_FILE=/etc/syswatch/api.token\n' > /etc/systemd/system/syswatch.service.d/60-token.conf
systemctl daemon-reload; restart
TOKEN="$(cat /etc/syswatch/api.token)"
[[ "$(curl -s -o /dev/null -w '%{http_code}' "$URL/api/agent")" == 401 ]] || fail "API open without token"
[[ "$(agent_has linux-marker-1 "$TOKEN")" == True ]] || fail "token rejected"
rm -f /etc/systemd/system/syswatch.service.d/60-token.conf; systemctl daemon-reload; restart
pass "API token authentication enforced on the real service (health stays public)"

bash "$ROOT/scripts/linux_crypto.sh" disable >/dev/null || fail "disable failed"
wait_health
[[ "$(curl -fsS "$URL/api/agent" | json "d['level']")" == UNKNOWN ]] || fail "disabled provider did not fail closed"
head -c 4 /var/lib/syswatch/agent_state.json | grep -q SWE1 || fail "encrypted state was overwritten"
pass "provider disabled: service fails closed (UNKNOWN), encrypted evidence untouched"
bash "$ROOT/scripts/linux_crypto.sh" enable --state-encryption >/dev/null || fail "enable failed"
wait_health
[[ "$(agent_has linux-marker-1)" == True ]] || fail "re-enable did not recover evidence"
pass "re-enable recovers encrypted evidence with the preserved key"

dpkg -r syswatch >/dev/null
[[ ! -e /etc/systemd/system/syswatch.service.d/50-syswatch-crypto.conf && ! -e /opt/syswatch-crypto ]] || fail "removal left crypto drop-in or venv"
[[ -f "$KEYFILE" && -f /var/lib/syswatch/agent_state.json ]] || fail "removal deleted keys or state"
pass "package removal deletes drop-in and venv, preserves keys and encrypted state"
echo "Linux crypto service lifecycle: $PASSED checks passed"

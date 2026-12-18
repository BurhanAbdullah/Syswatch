#!/bin/bash
# SYSWATCH macOS package lifecycle test. Run with sudo on a disposable macOS host (CI VM).
#   sudo tests/macos/lifecycle.sh <pkg> <upgrade-pkg>
set -euo pipefail
PKG="$1"; UPGRADE_PKG="$2"
BASE="/Library/Application Support/SYSWATCH"
APP="$BASE/app/syswatch"
URL=http://127.0.0.1:8080
LABEL=system/com.syswatch.agent
PASSED=0
pass() { PASSED=$((PASSED + 1)); echo "PASS: $*"; }
fail() { echo "FAIL: $*" >&2; tail -50 "$BASE/logs/syswatch.log" 2>/dev/null || true; exit 1; }
healthy() { curl -fsS --max-time 2 "$URL/api/health" 2>/dev/null | grep -q '"agent": "online"'; }
wait_health() {  # wait_health yes|no seconds
  for _ in $(seq 1 "${2:-60}"); do
    if healthy; then [[ "$1" == yes ]] && return 0; else [[ "$1" == no ]] && return 0; fi
    sleep 1
  done
  fail "health did not become '$1'"
}
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {}, {'d': d}))" "$1"; }
daemon_pid() { launchctl print "$LABEL" 2>/dev/null | awk '/^\tpid = / {print $3}'; }
bootstrap() {  # launchd may still be tearing the job down right after bootout (error 5): retry, bounded
  for _ in $(seq 1 20); do
    launchctl bootstrap system /Library/LaunchDaemons/com.syswatch.agent.plist 2>/dev/null && return 0
    sleep 1
  done
  fail "launchctl bootstrap kept failing"
}
as_daemon_env() { env SYSWATCH_STATE_DIR="$BASE/state" SYSWATCH_KEY_DIR="$BASE/keys" SYSWATCH_KEY_BACKEND=file \
                    SYSWATCH_KEY_GROUP_READABLE=1 "$@"; }

[[ ! -e /Library/LaunchDaemons/com.syswatch.agent.plist ]] || fail "host is not clean"

# 1. Clean install
installer -pkg "$PKG" -target / -verboseR
wait_health yes
pass "clean install; daemon healthy"
launchctl print "$LABEL" | grep -q "state = running" || fail "launchd job not running"
PID="$(daemon_pid)"; [[ -n "$PID" ]] || fail "no daemon pid"
[[ "$(ps -o user= -p "$PID" | tr -d ' ')" == "_syswatch" ]] || fail "daemon is not running as _syswatch"
[[ "$(id -u _syswatch)" -ne 0 ]] || fail "_syswatch has uid 0"
pass "launchd daemon runs as dedicated non-root account _syswatch"
[[ "$(stat -f '%Su:%Sg %Lp' "$BASE/state")" == "_syswatch:_syswatch 750" ]] || fail "state dir ownership/mode"
[[ "$(stat -f '%Su:%Sg %Mp%Lp' "$BASE/keys")" == "root:_syswatch 2750" ]] || fail "keys dir ownership/mode"
[[ "$(stat -f '%Su %Lp' /Library/LaunchDaemons/com.syswatch.agent.plist)" == "root 644" ]] || fail "plist ownership"
pass "filesystem ownership and permissions (state 0750, keys root:_syswatch 2750, plist root 0644)"

# 2. API, dashboard, monitoring
M="$(curl -fsS "$URL/api/metrics")"
[[ "$(echo "$M" | json "d['platform'].startswith('Darwin')")" == True ]] || fail "platform not Darwin"
[[ "$(echo "$M" | json "0 <= d['cpu'] <= 100 and 0 < d['memory'] <= 100 and d['processes'] > 10 and d['uptime_seconds'] > 0")" == True ]] || fail "metrics out of range"
[[ "$(echo "$M" | json "d['firewall']['backend']")" == macos-application-firewall ]] || fail "firewall backend"
[[ "$(curl -fsS "$URL/api/processes" | json "len(d['processes']) > 10 and any(p['pid'] == 1 for p in d['processes'])")" == True ]] || fail "processes"
[[ "$(curl -fsS "$URL/api/network-intelligence" | json "d['source']")" == macos-netstat ]] || fail "network adapter"
[[ "$(curl -fsS "$URL/api/filesystem-behavior" | json "'files_observed' in d")" == True ]] || fail "filesystem adapter"
[[ "$(curl -fsS "$URL/api/crypto" | json "d['provider']['post_quantum_ready']")" == True ]] || fail "crypto provider in daemon"
DASH="$(mktemp)"
curl -fsS "$URL/" -o "$DASH" && grep -q SYSWATCH "$DASH" || fail "dashboard page"
rm -f "$DASH"
pass "API, dashboard, process/network/filesystem/crypto adapters return native macOS data"
code="$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: evil.example' "$URL/api/metrics")"
[[ "$code" == 403 ]] || fail "untrusted Host returned $code"
if lsof -nP -iTCP:8080 -sTCP:LISTEN | awk 'NR>1 {print $9}' | grep -v '^127.0.0.1:8080$'; then fail "non-loopback listener"; fi
pass "loopback-only listener; untrusted Host header rejected (403)"

# 3. launchd control and crash recovery
launchctl kickstart -k "$LABEL"; sleep 2; wait_health yes; pass "restart (kickstart -k)"
launchctl bootout "$LABEL"; wait_health no 30; pass "stop (bootout) closes the listener"
bootstrap; wait_health yes; pass "start (bootstrap)"
PID="$(daemon_pid)"; kill -9 "$PID"; sleep 12; wait_health yes 60
[[ "$(daemon_pid)" != "$PID" ]] || fail "daemon not restarted after crash"
pass "crash recovery: launchd KeepAlive restarted the killed daemon"

# 4. Keys and encrypted evidence (root writes keys; _syswatch daemon reads them)
as_daemon_env "$APP" crypto keys create >/dev/null
KID="$(as_daemon_env "$APP" crypto keys list | json "d[0]['kid']")"
[[ "$(stat -f '%Su:%Sg %Lp' "$BASE/keys/material/$KID.key")" == "root:_syswatch 640" ]] || fail "key file ownership/mode"
[[ "$(as_daemon_env "$APP" crypto selftest | json "d['ok']")" == True ]] || fail "crypto selftest"
pass "root-owned group-readable key created; selftest passed"
/usr/libexec/PlistBuddy -c "Add :EnvironmentVariables:SYSWATCH_STATE_ENCRYPTION string aes-256-gcm" /Library/LaunchDaemons/com.syswatch.agent.plist
launchctl bootout "$LABEL"; wait_health no 30
bootstrap; wait_health yes
sudo -u _syswatch env SYSWATCH_STATE_DIR="$BASE/state" SYSWATCH_KEY_DIR="$BASE/keys" SYSWATCH_KEY_BACKEND=file \
  SYSWATCH_KEY_GROUP_READABLE=1 SYSWATCH_STATE_ENCRYPTION=aes-256-gcm "$APP" signal new_port lifecycle-marker-1 >/dev/null
head -c 4 "$BASE/state/agent_state.json" | grep -q SWE1 || fail "state not encrypted at rest"
if grep -q lifecycle-marker-1 "$BASE/state/agent_state.json"; then fail "plaintext marker at rest"; fi
[[ "$(curl -fsS "$URL/api/agent" | json "any(e['detail'] == 'lifecycle-marker-1' for e in d['events'])")" == True ]] || fail "daemon cannot read encrypted state"
pass "encrypted evidence written and read by the _syswatch daemon with a root-managed key"

# 5. Keychain Services backend (interactive user context)
KC="$(mktemp -d)/syswatch-lifecycle.keychain-db"; KCPW="$(openssl rand -hex 16)"
printf 'create-keychain -p %s "%s"\nunlock-keychain -p %s "%s"\n' "$KCPW" "$KC" "$KCPW" "$KC" | security -i
KDIR="$(mktemp -d)"
SYSWATCH_KEYCHAIN="$KC" SYSWATCH_KEY_DIR="$KDIR" SYSWATCH_KEY_BACKEND=keychain "$APP" crypto keys create >/dev/null
[[ "$(SYSWATCH_KEYCHAIN="$KC" SYSWATCH_KEY_DIR="$KDIR" SYSWATCH_KEY_BACKEND=keychain "$APP" crypto selftest | json "d['aead']['backend'] + str(d['ok'])")" == keychainTrue ]] || fail "keychain backend"
[[ -z "$(ls "$KDIR" | grep material || true)" ]] || fail "keychain backend wrote key files"
security delete-keychain "$KC"
pass "Keychain Services backend stores keys in the keychain (no key files)"

# 6. Upgrade
BEFORE="$("$APP" version)"
installer -pkg "$UPGRADE_PKG" -target /
wait_health yes
AFTER="$("$APP" version)"
[[ "$BEFORE" != "$AFTER" ]] || fail "version unchanged after upgrade"
/usr/libexec/PlistBuddy -c "Add :EnvironmentVariables:SYSWATCH_STATE_ENCRYPTION string aes-256-gcm" /Library/LaunchDaemons/com.syswatch.agent.plist
launchctl bootout "$LABEL"; wait_health no 30
bootstrap; wait_health yes
[[ "$(curl -fsS "$URL/api/agent" | json "any(e['detail'] == 'lifecycle-marker-1' for e in d['events'])")" == True ]] || fail "evidence lost in upgrade"
pass "upgrade $BEFORE -> $AFTER preserved keys and encrypted evidence"

# 7. Uninstall (preserve), reinstall, purge
"$BASE/uninstall.sh"
[[ ! -e /Library/LaunchDaemons/com.syswatch.agent.plist && ! -e "$BASE/app" ]] || fail "uninstall left app files"
for _ in $(seq 1 20); do launchctl print "$LABEL" >/dev/null 2>&1 || break; sleep 1; done
! launchctl print "$LABEL" >/dev/null 2>&1 || fail "daemon still loaded"
wait_health no 10
[[ -f "$BASE/state/agent_state.json" && -f "$BASE/keys/material/$KID.key" ]] || fail "uninstall removed state or keys"
pass "uninstall removed daemon and app; preserved state and keys"
installer -pkg "$UPGRADE_PKG" -target /
wait_health yes
pass "reinstall after uninstall recovers a healthy daemon"
"$BASE/uninstall.sh" --purge-data
[[ ! -e "$BASE" ]] || fail "purge left data"
! id _syswatch >/dev/null 2>&1 || fail "purge left the service account"
pass "explicit purge removes data and the service account"
echo "macOS lifecycle: $PASSED checks passed"

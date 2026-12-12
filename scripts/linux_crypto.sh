#!/usr/bin/env bash
# Opt-in cryptography provider for the Linux SYSWATCH service.
#
#   sudo scripts/linux_crypto.sh enable [--state-encryption]
#   sudo scripts/linux_crypto.sh disable
#   sudo scripts/linux_crypto.sh status
#
# The default Linux install stays standard-library only and runs /usr/bin/python3.
# `enable` creates /opt/syswatch-crypto/venv with the hash-pinned provider from
# requirements-crypto.txt and points the service at it through a systemd drop-in
# (/etc/systemd/system/syswatch.service.d/50-syswatch-crypto.conf). The unit file,
# sandbox, account and state directory are unchanged. Keys live in /etc/syswatch/keys
# (root:syswatch 2750, key files 0640): the service can read them, never replace them.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV=/opt/syswatch-crypto/venv
DROPIN_DIR=/etc/systemd/system/syswatch.service.d
DROPIN="$DROPIN_DIR/50-syswatch-crypto.conf"
ENVFILE=/etc/syswatch/crypto.env
KEYS=/etc/syswatch/keys
APP=/opt/syswatch

die() { echo "SYSWATCH crypto: $*" >&2; exit 1; }
[[ "$(id -u)" -eq 0 ]] || die "run with sudo"
[[ -f "$APP/syswatch/api/server.py" ]] || die "SYSWATCH is not installed in $APP"
getent group syswatch >/dev/null || die "the syswatch group does not exist (install SYSWATCH first)"

wait_health() {
  for _ in $(seq 1 60); do
    curl -fsS --max-time 2 http://127.0.0.1:8080/api/health 2>/dev/null | grep -q '"agent": "online"' && return 0
    sleep 1
  done
  journalctl -u syswatch.service -n 40 --no-pager >&2 || true
  die "service did not become healthy"
}

crypto_cli() {
  env SYSWATCH_KEY_DIR="$KEYS" SYSWATCH_KEY_BACKEND=file SYSWATCH_KEY_GROUP_READABLE=1 \
    "$VENV/bin/python" "$APP/syswatch/api/cli.py" crypto "$@"
}

case "${1:-}" in
  enable)
    STATE_ENC=0
    [[ "${2:-}" == "--state-encryption" ]] && STATE_ENC=1
    python3 -c 'import venv, ensurepip' 2>/dev/null || die "python3-venv is required (sudo apt install python3-venv)"
    install -d -m 0755 /opt/syswatch-crypto
    python3 -m venv --clear "$VENV"
    "$VENV/bin/pip" install --disable-pip-version-check --no-cache-dir --require-hashes -r "$ROOT/requirements-crypto.txt"
    "$VENV/bin/python" -c "import sys; sys.path.insert(0, '$APP'); from syswatch.security import provider_status as p; s = p(); assert s['post_quantum_ready'], s"
    install -d -m 0755 /etc/syswatch
    install -d -m 2750 -o root -g syswatch "$KEYS"
    {
      echo "SYSWATCH_PYTHON=$VENV/bin/python"
      echo "SYSWATCH_KEY_DIR=$KEYS"
      echo "SYSWATCH_KEY_BACKEND=file"
      echo "SYSWATCH_KEY_GROUP_READABLE=1"
      if [[ "$STATE_ENC" -eq 1 ]]; then echo "SYSWATCH_STATE_ENCRYPTION=aes-256-gcm"; fi
    } > "$ENVFILE.tmp"
    chmod 0644 "$ENVFILE.tmp"; mv -f "$ENVFILE.tmp" "$ENVFILE"
    if [[ "$STATE_ENC" -eq 1 ]] && ! crypto_cli keys list | grep -q '"status": "active"'; then
      crypto_cli keys create >/dev/null
    fi
    install -d -m 0755 "$DROPIN_DIR"
    cat > "$DROPIN.tmp" <<CONF
# Managed by scripts/linux_crypto.sh. Remove with: sudo scripts/linux_crypto.sh disable
[Service]
EnvironmentFile=$ENVFILE
ExecStart=
ExecStart=$VENV/bin/python $APP/syswatch/api/server.py
CONF
    chmod 0644 "$DROPIN.tmp"; mv -f "$DROPIN.tmp" "$DROPIN"
    systemctl daemon-reload
    systemctl reset-failed syswatch.service 2>/dev/null || true  # several admin restarts can hit StartLimitBurst
    systemctl restart syswatch.service
    wait_health
    curl -fsS http://127.0.0.1:8080/api/crypto | python3 -c "import json,sys; d=json.load(sys.stdin); assert d['provider']['post_quantum_ready'], d; print(json.dumps(d, indent=2))"
    echo "SYSWATCH crypto provider enabled for the service (state encryption: $([[ $STATE_ENC -eq 1 ]] && echo on || echo off))."
    ;;
  disable)
    if grep -q '^SYSWATCH_STATE_ENCRYPTION=' "$ENVFILE" 2>/dev/null && head -c 4 /var/lib/syswatch/agent_state.json 2>/dev/null | grep -q SWE1; then
      echo "WARNING: /var/lib/syswatch/agent_state.json is encrypted. Without the provider the service will report" >&2
      echo "         agent state as UNKNOWN (fail closed) until encryption is re-enabled. Keys are preserved in $KEYS." >&2
    fi
    rm -f "$DROPIN" "$ENVFILE"
    rmdir "$DROPIN_DIR" 2>/dev/null || true
    rm -rf /opt/syswatch-crypto
    systemctl daemon-reload
    systemctl reset-failed syswatch.service 2>/dev/null || true  # several admin restarts can hit StartLimitBurst
    systemctl restart syswatch.service
    wait_health
    echo "SYSWATCH crypto provider disabled; keys preserved in $KEYS."
    ;;
  status)
    [[ -f "$DROPIN" ]] && echo "enabled ($DROPIN)" || echo "disabled"
    curl -fsS http://127.0.0.1:8080/api/crypto 2>/dev/null || true
    echo
    ;;
  *) echo "usage: sudo $0 enable [--state-encryption] | disable | status" >&2; exit 2 ;;
esac

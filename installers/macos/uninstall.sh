#!/bin/bash
# SYSWATCH macOS uninstaller.
#   sudo "/Library/Application Support/SYSWATCH/uninstall.sh"               remove app, keep state + keys
#   sudo "/Library/Application Support/SYSWATCH/uninstall.sh" --purge-data  also delete state, keys, logs, account
set -euo pipefail
[[ "$(id -u)" -eq 0 ]] || { echo "Run with sudo" >&2; exit 1; }
PURGE=0
for arg in "$@"; do
  case "$arg" in
    --purge-data) PURGE=1 ;;
    *) echo "usage: uninstall.sh [--purge-data]" >&2; exit 2 ;;
  esac
done
BASE="/Library/Application Support/SYSWATCH"
/bin/launchctl bootout system/com.syswatch.agent >/dev/null 2>&1 || true
/bin/rm -f /Library/LaunchDaemons/com.syswatch.agent.plist
[[ -L /usr/local/bin/syswatch ]] && /bin/rm -f /usr/local/bin/syswatch
/bin/rm -rf "$BASE/app"
/usr/sbin/pkgutil --forget com.syswatch.agent >/dev/null 2>&1 || true
if [[ "$PURGE" -eq 1 ]]; then
  /bin/rm -rf "$BASE"
  /usr/bin/dscl . -delete /Users/_syswatch >/dev/null 2>&1 || true
  /usr/bin/dscl . -delete /Groups/_syswatch >/dev/null 2>&1 || true
  echo "SYSWATCH removed, including local state, keys, logs and the _syswatch account."
else
  /bin/rm -f "$BASE/uninstall.sh"
  echo "SYSWATCH removed; local state and keys preserved in $BASE (state/, keys/, logs/)."
  echo "Back up any evidence and keys, then run with --purge-data or delete that folder to remove them."
fi

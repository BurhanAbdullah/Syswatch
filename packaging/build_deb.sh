#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:?version required, e.g. 1.0.0}"
SOURCE_REF="${2:-HEAD}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]

SOURCE_DATE_EPOCH="$(git show -s --format=%ct "$SOURCE_REF")"
ROOT="$(mktemp -d "${TMPDIR:-/tmp}/syswatch-deb.XXXXXX")"
trap 'rm -rf "$ROOT"' EXIT

mkdir -p "$ROOT/DEBIAN" "$ROOT/opt/syswatch" "$ROOT/usr/local/bin"
chmod 0755 "$ROOT/DEBIAN" "$ROOT/opt/syswatch" "$ROOT/usr/local/bin"

# Package only runtime and operator-facing files. Do not include repository
# metadata, tests, research, local results or unrelated development material.
# The source remains publicly available under the versioned licence; this
# allowlist is packaging hygiene, not a claim that GitHub source is hidden.
git archive --format=tar --prefix=syswatch/ "$SOURCE_REF" \
  LICENSE README.md syswatch web bin packaging/linux scripts/linux_crypto.sh \
  | tar -x -C "$ROOT/opt/syswatch" --strip-components=1

# The manifest generator may provision the build-specific public key in
# verify.py (ephemeral in tests/previews, vendor key in stable releases). Keep
# the verifier shipped in the package byte-for-byte aligned with the manifest.
install -m 0644 "$REPO/syswatch/integrity/verify.py" \
  "$ROOT/opt/syswatch/syswatch/integrity/verify.py"

# Generated release evidence is intentionally untracked and therefore cannot
# be obtained from git archive. Require the signed manifest explicitly.
for file in manifest.json manifest.sig; do
  source_file="$REPO/syswatch/integrity/$file"
  test -s "$source_file" || { echo "Missing signed integrity artifact: $source_file" >&2; exit 1; }
  install -m 0644 "$source_file" "$ROOT/opt/syswatch/syswatch/integrity/$file"
done

# Ensure recipients receive the exact licence governing this distribution.
install -D -m 0644 "$ROOT/opt/syswatch/LICENSE" "$ROOT/usr/share/doc/syswatch/copyright"
printf '%s\n' "$VERSION" > "$ROOT/opt/syswatch/VERSION"

# Normalize the archive's directory permissions so the installed package is
# traversable by the unprivileged SYSWATCH service user and CLI users.
find "$ROOT/opt/syswatch" -type d -exec chmod 0755 {} +
find "$ROOT/opt/syswatch" -type f -name '*.sh' -exec chmod 0755 {} +
chmod 0755 "$ROOT/opt/syswatch/bin/syswatch"

find "$ROOT/opt/syswatch" -print0 | xargs -0 touch --date="@$SOURCE_DATE_EPOCH"

cat > "$ROOT/DEBIAN/control" <<EOF
Package: syswatch
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: amd64
Depends: python3, systemd, passwd
Maintainer: Burhan Abdullah
Description: SYSWATCH PRO host security monitoring
 Local-first host security monitoring and intrusion detection dashboard.
EOF

cat > "$ROOT/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if ! getent group syswatch >/dev/null; then groupadd --system syswatch; fi
if ! getent passwd syswatch >/dev/null; then
  useradd --system --gid syswatch --home-dir /var/lib/syswatch --no-create-home --shell /usr/sbin/nologin syswatch
fi
install -d -m 0750 -o syswatch -g syswatch /var/lib/syswatch
chown -R root:root /opt/syswatch
install -m 0755 /opt/syswatch/bin/syswatch /usr/local/bin/syswatch
cat > /etc/systemd/system/syswatch.service <<SERVICE
[Unit]
Description=SYSWATCH Pro Host Security Monitor
After=network.target

[Service]
Type=simple
User=syswatch
Group=syswatch
WorkingDirectory=/opt/syswatch
Environment=SYSWATCH_STATE_DIR=/var/lib/syswatch
Environment=SYSWATCH_REQUIRE_INTEGRITY=1
ExecStart=/usr/bin/python3 /opt/syswatch/syswatch/api/server.py
Restart=on-failure
RestartSec=3
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=read-only
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
RestrictRealtime=true
CapabilityBoundingSet=
AmbientCapabilities=
ReadWritePaths=/var/lib/syswatch
StateDirectory=syswatch
StateDirectoryMode=0750

[Install]
WantedBy=multi-user.target
SERVICE
cat > /usr/local/bin/syswatch-signal <<'SIGNAL'
#!/bin/sh
set -e
export SYSWATCH_STATE_DIR="${SYSWATCH_STATE_DIR:-/var/lib/syswatch}"
[ -r /etc/syswatch/crypto.env ] && { set -a; . /etc/syswatch/crypto.env; set +a; }
# Drop to the service account when invoked as root (audit SW-2026-004).
if [ "$(id -u)" -eq 0 ] && getent passwd syswatch >/dev/null 2>&1 && command -v runuser >/dev/null 2>&1; then
  exec runuser -u syswatch -- env SYSWATCH_STATE_DIR="$SYSWATCH_STATE_DIR" SYSWATCH_PYTHON="${SYSWATCH_PYTHON:-python3}" SYSWATCH_STATE_ENCRYPTION="${SYSWATCH_STATE_ENCRYPTION:-}" SYSWATCH_STATE_EPHEMERAL="${SYSWATCH_STATE_EPHEMERAL:-}" SYSWATCH_KEY_DIR="${SYSWATCH_KEY_DIR:-}" SYSWATCH_KEY_BACKEND="${SYSWATCH_KEY_BACKEND:-}" SYSWATCH_KEY_GROUP_READABLE="${SYSWATCH_KEY_GROUP_READABLE:-}" /opt/syswatch/syswatch/agents/feed_signal.sh "$@"
fi
exec /opt/syswatch/syswatch/agents/feed_signal.sh "$@"
SIGNAL
chmod 0755 /usr/local/bin/syswatch-signal
# Web access log scan: read-only access to web server logs via the adm group,
# run once a minute by a timer. Removed again by postrm.
if getent group adm >/dev/null; then usermod -a -G adm syswatch; fi
install -m 0644 /opt/syswatch/packaging/linux/syswatch-webscan.service /etc/systemd/system/syswatch-webscan.service
install -m 0644 /opt/syswatch/packaging/linux/syswatch-webscan.timer /etc/systemd/system/syswatch-webscan.timer
install -m 0644 /opt/syswatch/packaging/linux/syswatch-webfiles.service /etc/systemd/system/syswatch-webfiles.service
install -m 0644 /opt/syswatch/packaging/linux/syswatch-webfiles.timer /etc/systemd/system/syswatch-webfiles.timer
systemctl daemon-reload
systemctl enable syswatch.service
if [ -d /run/systemd/system ] && [ "$(cat /proc/1/comm 2>/dev/null || true)" = "systemd" ]; then
  systemctl enable --now syswatch-webscan.timer syswatch-webfiles.timer || true
  systemctl restart syswatch.service || systemctl start syswatch.service
else
  echo "SYSWATCH: package installed; systemd is not PID 1, so the service was not started in this container."
fi
EOF
chmod 0755 "$ROOT/DEBIAN/postinst"

cat > "$ROOT/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
SYSTEMD_ACTIVE=0
if [ -d /run/systemd/system ] && [ "$(cat /proc/1/comm 2>/dev/null || true)" = "systemd" ]; then SYSTEMD_ACTIVE=1; fi
case "${1:-}" in
  remove|purge)
    if [ "$SYSTEMD_ACTIVE" -eq 1 ]; then systemctl disable --now syswatch-webscan.timer syswatch-webfiles.timer syswatch.service 2>/dev/null || true; fi
    rm -f /etc/systemd/system/syswatch.service /etc/systemd/system/syswatch-webscan.service /etc/systemd/system/syswatch-webscan.timer /etc/systemd/system/syswatch-webfiles.service /etc/systemd/system/syswatch-webfiles.timer /usr/local/bin/syswatch /usr/local/bin/syswatch-signal
    # Opt-in crypto provider (scripts/linux_crypto.sh); keys in /etc/syswatch/keys are preserved.
    rm -f /etc/systemd/system/syswatch.service.d/50-syswatch-crypto.conf /etc/syswatch/crypto.env
    rmdir /etc/systemd/system/syswatch.service.d 2>/dev/null || true
    rm -rf /opt/syswatch-crypto
    if [ "$SYSTEMD_ACTIVE" -eq 1 ]; then systemctl daemon-reload 2>/dev/null || true; fi
    # Deliberately preserve /var/lib/syswatch and its service identity on
    # package removal/purge. Data deletion must be an explicit operator action.
    ;;
esac
EOF
chmod 0755 "$ROOT/DEBIAN/postrm"
chmod 0755 "$ROOT/DEBIAN"

OUTPUT="syswatch_${VERSION}_amd64.deb"
SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" dpkg-deb --build --root-owner-group "$ROOT" "$OUTPUT" >/dev/null
printf 'SYSWATCH %s\nCommit %s\nSource-Date-Epoch %s\n' "$VERSION" "$(git rev-parse "$SOURCE_REF")" "$SOURCE_DATE_EPOCH" > RELEASE-METADATA.txt
sha256sum "$OUTPUT" > SHA256SUMS

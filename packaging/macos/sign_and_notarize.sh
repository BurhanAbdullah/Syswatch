#!/bin/bash
# Developer ID sign, notarize and staple a SYSWATCH package when Apple credentials are configured;
# otherwise print UNSIGNED and leave the package untouched. Never self-signs.
#
#   packaging/macos/sign_and_notarize.sh <unsigned.pkg> <app-dir-or-empty>
#
# Secrets (environment):
#   APPLE_APP_CERT_P12_BASE64, APPLE_INSTALLER_CERT_P12_BASE64, APPLE_CERT_PASSWORD
#   APPLE_APP_IDENTITY        e.g. "Developer ID Application: Example (TEAMID)"
#   APPLE_INSTALLER_IDENTITY  e.g. "Developer ID Installer: Example (TEAMID)"
#   APPLE_ID, APPLE_TEAM_ID, APPLE_APP_PASSWORD (app-specific password for notarytool)
# Modes:
#   codesign-app <app-dir>   sign every Mach-O in the bundle with hardened runtime + timestamp (before pkgbuild)
#   sign-pkg <pkg>           productsign, notarize (--wait), staple, spctl assess (after productbuild)
set -euo pipefail
MODE="${1:?mode}"; TARGET="${2:?target}"
if [[ -z "${APPLE_CERT_PASSWORD:-}" || -z "${APPLE_TEAM_ID:-}" ]]; then
  echo "UNSIGNED: Apple Developer ID credentials are not configured. Signing/notarization gate remains open."
  exit 0
fi
KC="$RUNNER_TEMP/syswatch-signing.keychain-db"
KCPW="$(openssl rand -hex 24)"
setup_keychain() {
  [[ -f "$KC" ]] && return 0
  security create-keychain -p "$KCPW" "$KC"
  security set-keychain-settings -lut 3600 "$KC"
  security unlock-keychain -p "$KCPW" "$KC"
  for var in APPLE_APP_CERT_P12_BASE64 APPLE_INSTALLER_CERT_P12_BASE64; do
    p12="$RUNNER_TEMP/$var.p12"
    printf '%s' "${!var}" | base64 --decode > "$p12"
    security import "$p12" -k "$KC" -P "$APPLE_CERT_PASSWORD" -T /usr/bin/codesign -T /usr/bin/productsign
    rm -f "$p12"
  done
  security set-key-partition-list -S apple-tool:,apple: -s -k "$KCPW" "$KC" >/dev/null
  security list-keychains -d user -s "$KC" $(security list-keychains -d user | tr -d '"')
}
setup_keychain
case "$MODE" in
  codesign-app)
    # Nested code first, main executable last; hardened runtime is required for notarization.
    find "$TARGET" -type f \( -name '*.so' -o -name '*.dylib' \) -print0 |
      xargs -0 -n1 codesign --force --timestamp --options runtime --sign "$APPLE_APP_IDENTITY"
    codesign --force --timestamp --options runtime --sign "$APPLE_APP_IDENTITY" "$TARGET/syswatch"
    codesign --verify --deep --strict --verbose=2 "$TARGET/syswatch"
    ;;
  sign-pkg)
    productsign --sign "$APPLE_INSTALLER_IDENTITY" --keychain "$KC" "$TARGET" "$TARGET.signed"
    mv -f "$TARGET.signed" "$TARGET"
    pkgutil --check-signature "$TARGET"
    xcrun notarytool submit "$TARGET" --apple-id "$APPLE_ID" --team-id "$APPLE_TEAM_ID" \
      --password "$APPLE_APP_PASSWORD" --wait --timeout 30m | tee "$TARGET.notarization.log"
    grep -q "status: Accepted" "$TARGET.notarization.log" || { echo "notarization not accepted" >&2; exit 1; }
    xcrun stapler staple "$TARGET"
    spctl -a -vv -t install "$TARGET"
    echo "SIGNED+NOTARIZED: $TARGET"
    ;;
  *) echo "unknown mode $MODE" >&2; exit 2 ;;
esac

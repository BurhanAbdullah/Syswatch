#!/bin/bash
# Build an UNSIGNED SYSWATCH macOS installer package for the host architecture.
#   packaging/macos/build_pkg.sh <version> <commit>
# Output: dist/SYSWATCH-macOS-<arch>.pkg (+ .sha256). Signing/notarization is a separate, gated step.
set -euo pipefail
VERSION="${1:?version}"; COMMIT="${2:?commit}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "version must be x.y.z" >&2; exit 2; }
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ARCH="$(uname -m)"
# Minimum macOS the bundled native libraries support. arm64 uses upstream wheels (macOS 11+ ABI);
# a source-built x86_64 provider links Homebrew OpenSSL built for the build host, so pass its version.
MIN_MACOS="${SYSWATCH_MIN_MACOS:-13.0}"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
cd "$ROOT"

printf '%s (commit %s, macOS %s)\n' "$VERSION" "$COMMIT" "$ARCH" > "$WORK/VERSION"
SYSWATCH_VERSION_FILE="$WORK/VERSION" SYSWATCH_MACOS_ARCH="$ARCH" \
  python3 -m PyInstaller --clean --noconfirm --distpath "$WORK/dist" --workpath "$WORK/build" packaging/macos/syswatch_macos.spec

PAYLOAD="$WORK/root"
APPDIR="$PAYLOAD/Library/Application Support/SYSWATCH"
mkdir -p "$APPDIR" "$PAYLOAD/Library/LaunchDaemons"
cp -R "$WORK/dist/syswatch" "$APPDIR/app"
install -m 0644 "$ROOT/LICENSE" "$APPDIR/LICENSE"
install -m 0755 installers/macos/uninstall.sh "$APPDIR/uninstall.sh"
packaging/macos/sign_and_notarize.sh codesign-app "$APPDIR/app"
install -m 0644 packaging/macos/com.syswatch.agent.plist "$PAYLOAD/Library/LaunchDaemons/com.syswatch.agent.plist"
plutil -lint "$PAYLOAD/Library/LaunchDaemons/com.syswatch.agent.plist"
chmod 0755 packaging/macos/scripts/preinstall packaging/macos/scripts/postinstall

# Clickable app in /Applications: its icon is the SYSWATCH radar mark, and opening it shows the dashboard window.
APPBUNDLE="$PAYLOAD/Applications/SYSWATCH.app"
mkdir -p "$APPBUNDLE/Contents/MacOS" "$APPBUNDLE/Contents/Resources"
install -m 0644 packaging/icons/syswatch.icns "$APPBUNDLE/Contents/Resources/syswatch.icns"
cat > "$APPBUNDLE/Contents/MacOS/SYSWATCH" <<'SH'
#!/bin/sh
# Opens the SYSWATCH dashboard window from the installed application folder.
exec "/Library/Application Support/SYSWATCH/app/syswatch" window
SH
chmod 0755 "$APPBUNDLE/Contents/MacOS/SYSWATCH"
cat > "$APPBUNDLE/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>SYSWATCH</string>
  <key>CFBundleDisplayName</key><string>SYSWATCH</string>
  <key>CFBundleIdentifier</key><string>com.syswatch.app</string>
  <key>CFBundleExecutable</key><string>SYSWATCH</string>
  <key>CFBundleIconFile</key><string>syswatch</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>LSMinimumSystemVersion</key><string>$MIN_MACOS</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST
plutil -lint "$APPBUNDLE/Contents/Info.plist"

pkgbuild --root "$PAYLOAD" --identifier com.syswatch.agent --version "$VERSION" --install-location / \
  --scripts packaging/macos/scripts --ownership recommended "$WORK/component.pkg"

cat > "$WORK/distribution.xml" <<XML
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
  <title>SYSWATCH $VERSION</title>
  <options customize="never" require-scripts="true" hostArchitectures="$ARCH"/>
  <volume-check><allowed-os-versions><os-version min="$MIN_MACOS"/></allowed-os-versions></volume-check>
  <choices-outline><line choice="default"><line choice="com.syswatch.agent"/></line></choices-outline>
  <choice id="default"/>
  <choice id="com.syswatch.agent" visible="false"><pkg-ref id="com.syswatch.agent"/></choice>
  <pkg-ref id="com.syswatch.agent" version="$VERSION" onConclusion="none">component.pkg</pkg-ref>
</installer-gui-script>
XML
mkdir -p dist
OUT="dist/SYSWATCH-macOS-$ARCH.pkg"
productbuild --distribution "$WORK/distribution.xml" --package-path "$WORK" "$OUT"
packaging/macos/sign_and_notarize.sh sign-pkg "$OUT"
shasum -a 256 "$OUT" | tee "$OUT.sha256"
echo "Built $OUT"

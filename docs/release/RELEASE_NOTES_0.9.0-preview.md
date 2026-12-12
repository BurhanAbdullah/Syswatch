# SYSWATCH 0.9.0 — Preview (UNSIGNED)

**This is an unsigned preview build for testers, not a stable public release.** Windows will show
a SmartScreen "Unknown publisher" warning; macOS Gatekeeper will block a double-click. Always verify
the SHA-256 checksum (below) before installing. A signed, notarized `1.0.0` will follow once code-signing
certificates are in place.

## What SYSWATCH is
A local-first, least-privilege endpoint security monitor for one machine. Read-only telemetry, a
loopback-only dashboard, authenticated encryption (AES-256-GCM), and post-quantum-**ready** key
exchange (ML-KEM-768 + X25519) and signatures (ML-DSA-65). It is not antivirus/EDR, and makes no
claim of being unbreakable or quantum-proof.

## Platforms in this preview
| Platform | Asset | Validation |
|---|---|---|
| Windows 10/11 x64 | `SYSWATCH-Setup-x64.exe`, `SYSWATCH-Windows-x64.zip` | CI lifecycle 18/18; reboot-recovery PASSED on real Windows 11 24H2 |
| macOS 13+ Apple Silicon | `SYSWATCH-macOS-arm64.pkg` | CI lifecycle 16/16 on real macOS 15 |
| macOS Intel (experimental) | `SYSWATCH-macOS-x86_64.pkg` | Provider built from source; lifecycle 16/16 |
| Ubuntu 24.04 amd64 | `syswatch_0.9.0_amd64.deb` | systemd deb lifecycle + crypto-service lifecycle |

## Verify before installing
Download `SHA256SUMS.txt` alongside the assets and compare:
```
# Windows
Get-FileHash .\SYSWATCH-Setup-x64.exe -Algorithm SHA256
# macOS / Linux
shasum -a 256 SYSWATCH-macOS-arm64.pkg
sha256sum syswatch_0.9.0_amd64.deb
```

## Known limitations
- Unsigned: SmartScreen/Gatekeeper warnings until signing is complete.
- macOS reboot-recovery not yet tested on real Apple hardware (Windows passed on real hardware).
- The Linux service uses the system Python; its post-quantum provider is opt-in (`scripts/linux_crypto.sh`).
- No remote management; the dashboard is loopback-only by design. API login is opt-in.

## Install & use
See `docs/guide/GETTING_STARTED.md` and `docs/installation/`.

## Honest security statement
SYSWATCH is developed with post-quantum cryptographic readiness. Specific algorithms and
capabilities are documented by release. No software can be guaranteed quantum-proof or immune to
compromise.

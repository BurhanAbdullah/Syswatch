# Release Checklist

Implementation and release approval are separate. Building a package does not approve it. Each gate below must be met **or reported as a blocker**; none may be bypassed.

## 1. Source
- [ ] Release commit is on `main`, reviewed, and tagged `vX.Y.Z`. The tag is signed (`git tag -s`), and the signature is verified by the release workflow
- [ ] `git status` clean; built from a clean checkout in CI, never from a workstation

## 2. Mandatory CI (all green on the tagged commit)
- [ ] `SYSWATCH CI`, `validation`, `hardening`, `security supply chain` (pip-audit, SBOMs, bandit medium+ = 0, secret scan = 0)
- [ ] `SYSWATCH platforms and cryptography`: crypto + adapter tests on Ubuntu/Windows/macOS; Linux full regression; **Windows installer lifecycle**; **macOS package lifecycle**
- [ ] Linux Ubuntu 24.04 systemd lifecycle + deb reproducibility (existing `release.yml` gates)

## 3. Artifacts
| Platform | Artifact | Gate |
|---|---|---|
| Linux amd64 | `syswatch_<v>_amd64.deb` | existing release workflow |
| Windows x64 | `SYSWATCH-Setup-x64.exe`, `SYSWATCH-Windows-x64.zip` | lifecycle green; **Authenticode signing** |
| macOS arm64 | `SYSWATCH-macOS-arm64.pkg` | stable release workflow runs the full install/upgrade/uninstall lifecycle; **Developer ID signing + notarization + stapling** |
| macOS x86_64 (experimental) | `SYSWATCH-macOS-x86_64.pkg` | Source-built provider; lifecycle green on `macos-15-intel`; requires macOS 15+; same signing gates. Pin the build tooling before promoting it |

For every artifact:
- [ ] SHA-256 in `SHA256SUMS.txt`, re-verified after download from the release
- [ ] CycloneDX SBOM (runtime dependencies)
- [ ] Build provenance attestation (`actions/attest-build-provenance`) **after** lifecycle success
- [ ] Release manifest mapping artifact → commit → workflow run id
- [ ] Version, architecture, build id and supported OS versions stated in the release notes

## 4. Signing (never with invented certificates)

CI already contains the signing steps. They activate only when these repository secrets exist (Settings → Secrets and variables → Actions):

| Secret | Used by |
|---|---|
| `SYSWATCH_SIGN_PFX_BASE64`, `SYSWATCH_SIGN_PFX_PASSWORD` | `packaging/windows/sign.ps1`: signs `syswatch.exe` and the setup program, then `signtool verify /pa` |
| `APPLE_APP_CERT_P12_BASE64`, `APPLE_INSTALLER_CERT_P12_BASE64`, `APPLE_CERT_PASSWORD`, `APPLE_APP_IDENTITY`, `APPLE_INSTALLER_IDENTITY`, `APPLE_ID`, `APPLE_TEAM_ID`, `APPLE_APP_PASSWORD` | `packaging/macos/sign_and_notarize.sh`: hardened-runtime codesign of every Mach-O, productsign, `notarytool --wait`, staple, `spctl` |

Without the secrets, builds print `UNSIGNED` and record `signed: false` in `build-manifest.json`, and the verification job raises a warning. These signing paths have **not been executed yet** (no credentials). Expect to fix issues on their first real run, for example hardened-runtime entitlements for the embedded Python. Inno Setup's generated uninstaller (`unins000.exe`) is signed only once the installer script adds a `SignTool=` directive.

- [ ] Windows: Authenticode certificate held in a protected CI secret/HSM; `signtool verify /pa /v` passes
- [ ] Vendor integrity key: provision non-zero public key in `syswatch/integrity/verify.py`; store the 32-byte private seed as Actions secret `SYSWATCH_INTEGRITY_SEED_HEX`
- [ ] Vendor licence key: run `python hardening/license_tool.py keygen` offline; commit only the non-secret public key in `syswatch/licensing/license.py`; retain `hardening/keys/license_signing.seed` offline
- [ ] macOS: `productsign` with Developer ID Installer; `xcrun notarytool submit --wait` returns *Accepted*; `xcrun stapler staple`; `spctl -a -vv -t install` passes
- [ ] If credentials are unavailable: publish nothing, or publish a **pre-release** labelled "UNSIGNED TEST BUILD" with the gate listed as open

## 5. Release notes must state
- [ ] Supported vs preview platforms; validated architectures; unsupported features
- [ ] Cryptography actually implemented (`docs/security/POST_QUANTUM_CRYPTOGRAPHY.md`); no "quantum-proof"; no FIPS claim
- [ ] Known limitations (Linux service has no crypto provider; scan is Linux-only and runs a bounded set of read-only checks; no remote management; no API authentication)

## 6. Approval
- [ ] A maintainer other than the change author reviews the final audit report and approves publication

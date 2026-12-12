# SYSWATCH Final Security and Release Audit

| | |
|---|---|
| Branch | `audit/security-crypto-platforms` (base `main@fcc3156`; pre-change state preserved on `backup/pre-audit-2026-12-11`) |
| Evidence commit | `5cbd27f`: all workflows green, including `platforms.yml` run 48840803118 (10/10 jobs). The first evidence round was at `46992e4` |
| Date | 2026-12-11 |
| Release decision | **Not released.** Packages are unsigned CI test artifacts. Signing, notarization and maintainer approval are open gates (section 9) |

## 1. Changes made

1. **Security fixes** (SW-2026-001…012; see the [repository audit](SYSWATCH_FULL_REPOSITORY_AUDIT.md) and [hardening report](../security/SECURITY_HARDENING_REPORT.md)): destructive response engine made report-only; off-loopback binding refused; causal-evidence races, loss and corruption fixed; root-owned state prevented; legacy collector bounded; dashboard escaping; temp-file symlink fix; repository hygiene; handler exceptions logged and fail closed.
2. **Encryption** (`syswatch/security`): `SWE1` AES-256-GCM/ChaCha20-Poly1305 envelope, key ring (create/rotate/retire/revoke/destroy, checksummed metadata), file/DPAPI/Keychain backends, scrypt-wrapped backups, opt-in fail-closed state encryption, `syswatch crypto` CLI, `/api/crypto`.
3. **Post-quantum**: X-Wing (ML-KEM-768 + X25519), ML-DSA-65, composite Ed25519+ML-DSA-65, sealed export, negotiation with downgrade refusal.
4. **Windows**: native SCM service (ctypes), LocalService plus service SID plus a single privilege, Toolhelp32/netstat/ipconfig/GlobalMemoryStatusEx collectors, DPAPI, event log, Inno Setup installer with upgrade, uninstall and purge.
5. **macOS**: native collectors, a launchd daemon as `_syswatch`, a pkg with pre/postinstall, an uninstaller, Keychain backend.
6. **CI**: `platforms.yml` (crypto/adapters ×3 OS, Linux regression with provider, Windows and macOS lifecycle on real VMs); bandit, secret scan and provider audit/SBOM in `security.yml`.
7. **Docs and benchmarks**: `docs/audit`, `docs/security`, `docs/installation`, `docs/release`; `results/benchmarks`.
8. **Second round (remaining gates)**: opt-in API bearer-token authentication (`SYSWATCH_API_TOKEN_FILE`, `syswatch token create`); opt-in Linux service crypto provider (`scripts/linux_crypto.sh`, systemd drop-in, `/etc/syswatch/keys`); protected-state key outside the state directory; Ubuntu systemd deb lifecycle on every push; Playwright dashboard tests; independent artifact re-verification job; Authenticode and Developer ID/notarization steps that activate only when secrets exist; macOS x86_64 provider built from source.

## 2. Files modified

103 files changed against the base, 8,249 insertions and 1,311 deletions; 1,140 of the deletions are the removed developer `integrity.db`. New runtime modules: `syswatch/security/*`, `platform_runtime.py`, `platform_macos.py`, `windows_service.py`, `macos_app.py`. Modified runtime: `causal_engine.py`, `behavioral_baseline.py`, `filesystem_behavior.py`, `api/server.py`, `api/cli.py`, `platform_windows.py`, `windows_app.py`, `server/server.py`, `core/response_engine.sh`, `bin/syswatch`, `install.sh`/`build_deb.sh` (signal wrapper only), `web/index.html`. `git log backup/pre-audit-2026-12-11..audit/security-crypto-platforms` lists focused commits.

## 3. Tests executed (exact commands and counts)

| Where | Command | Result |
|---|---|---|
| Baseline, before changes (local) | `python -m pytest -q` | 143 passed |
| Final (local Linux, Python 3.13, Chromium only installed) | `python -m pytest -q` | **419 passed, 17 skipped** (skips: Windows/macOS live tests, Firefox/WebKit not installed locally) |
| Final (local) | `bash scripts/validate_cli_contract.sh` | passed |
| CI Linux full regression with provider (job 150179918438) | `python -m pytest -q -rs; validate_cli_contract.sh` | **415 passed, 10 skipped**; contract passed |
| CI crypto + adapters `ubuntu-24.04` / `windows-2025` / `macos-15` | `pytest tests/cryptography tests/windows tests/macos tests/security/test_dependency_boundary.py` | 213 / 211 / 216 passed (9 / 11 / 6 platform skips) |
| CI Windows installer job (150179919113) | `pytest tests/windows tests/cryptography`, then `tests\windows\lifecycle.ps1` | 200 passed; **lifecycle 18/18** |
| CI macOS arm64 package (150179918568) | `sudo bash tests/macos/lifecycle.sh` | **16/16** |
| CI macOS x86_64, experimental (150179918265) | provider from source (OpenSSL 3.5.10), pytest, lifecycle | 210 passed; **16/16** |
| CI Ubuntu systemd (150179918232) | `tests/test_debian_lifecycle.sh` + `tests/linux/crypto_service_lifecycle.sh` on a real deb install | existing lifecycle passed; **crypto service 9/9** |
| CI dashboard (150179918583) | Playwright Chromium, Firefox, WebKit × 1440/768/390 px + token prompt | **12 passed** (no console errors, no overflow, markup escaped, strict CSP in force) |
| CI independent verification (150182002531) | fresh runner downloads artifacts, `sha256sum --strict --check`, manifest commit, file magic | all checksums OK; manifests report `signed: false` |
| CI `security.yml` | pip-audit (4 sets incl. hash-pinned provider), bandit `-ll -ii`, `scripts/scan_secrets.py` | no known vulnerabilities; 0 bandit medium+; 0 secrets (the scanner caught a test token, which was then explicitly allow-listed) |
| CI existing workflows | CI, validation, hardening, Windows validation, CLI contract, website | all success |

Defects found only by real-OS testing (all fixed): Windows `os.fchmod`; PowerShell/CIM returning no processes as LocalService (replaced by Toolhelp32); Windows PowerShell 5.1 mangling sc.exe `binPath=` quotes; Inno Setup reporting success on a failed service start; Python ≥ 3.12.4 owner-only ACL from `mkdir(0o700)` (CVE-2024-4030 fix) locking the service out of its keys; `$PSScriptRoot` empty in PS 5.1 `param()` defaults; launchd bootstrap error 5; systemd start-limit during admin restarts; the CSP blocking eval-based browser waits (the tests were changed, not the CSP).

## 4. Unexecuted tests and why

- **Reboot recovery (Windows):** PASSED on a real Windows 11 24H2 desktop (build 26300, `DESKTOP-HPRH92R`) on 2026-12-12. Installer SHA-256 matched the CI build (`9db626a2…271f30`); after a full OS restart SYSWATCH auto-started as `NT AUTHORITY\LocalService` and the pre-reboot evidence marker survived; the harness then uninstalled it and removed all test data. This was also the first install validated on a Windows 11 **desktop** edition (CI uses Server 2025).
- **Reboot recovery (macOS):** still open — needs a real Apple device; GitHub-hosted macOS VMs cannot reboot mid-job.
- **Signing and notarization paths:** the code is in place but has never run, because no certificates or Apple credentials exist.
- **Windows 10/11 desktop editions, Windows ARM64, macOS 13/14, physical hardware:** not available as runners.
- **Penetration testing:** none performed. **ML-KEM ACVP decapsulation (expanded keys) and encapsulation KATs:** not supported by the library API.
- **Low-end hardware benchmarks:** one development VM plus shared CI runners only.

## 5. Build artifacts (unsigned, workflow run 48840803118, 30-day retention, not published)

| Artifact | SHA-256 (computed on the build runner, re-verified on a fresh runner) |
|---|---|
| `SYSWATCH-Setup-x64.exe` (= 0.9.0) | `ffe2061fa751e6be36173f6c5f6546987eda30db531f9e05e691e8516a8be3bc` |
| `SYSWATCH-Setup-x64-0.9.1.exe` (upgrade test) | `cbcd9686863877a6cda70514538ca98859f2c9bb7a346bf76831aafda8cb4c50` |
| `SYSWATCH-Windows-x64.zip` | `ae19d26d72d6a061954a88fd65ded813ae934d70ed1ca376572a7d9cf158bbb3` |
| `SYSWATCH-Windows-x64.sbom.cdx.json` | `da9da406165087a50cd8efa34e941db7cc5757de31a6bd1d841b15a8f0dc85fc` |
| `SYSWATCH-macOS-arm64.pkg` (= 0.9.0) | `1502faa961f139149ccfe01e6a58d5c9c105f8fcdce7291b3316af001f04a23d` |
| `SYSWATCH-macOS-arm64-0.9.1.pkg` (upgrade test) | `58788342ca7bf9a97819b1ba81e0551656a9aeed02dfefd3c8ceacddae416179` |
| `SYSWATCH-macOS-arm64.sbom.cdx.json` | `1238eee16c8debfbf23300bc2fe344952a4028d6226674b08ed5796779840a14` |
| `SYSWATCH-macOS-x86_64-0.9.0.pkg` (experimental) | `b7bd46320307221031f0277608aab0dee6538234682bd0cf1c2c441c1cae93db` (not covered by the verification job) |

Each upload carries `SHA256SUMS.txt` and `build-manifest.json` (commit, workflow, run id, runner, signed, notarized). No provenance attestation was generated for these test builds; attestation belongs in the release workflow after signing. Windows/macOS installers are not byte-reproducible yet (embedded timestamps).

## 6. Cryptography actually implemented

AES-256-GCM, ChaCha20-Poly1305, X25519, Ed25519, ML-KEM-768 (FIPS 203), ML-DSA-65 (FIPS 204), X-Wing hybrid KEM, HKDF-SHA256, SHA3-256/SHAKE256, scrypt; provider pyca/cryptography 51.0.1 (OpenSSL 4.1.1 bundled in the wheel, as recorded by CI). **Not implemented:** SLH-DSA, ML-KEM-1024, ML-DSA-87. **Not claimed:** FIPS 140 validation, quantum-proof security.

## 7. Platform support actually validated

| Platform | Status |
|---|---|
| Ubuntu 24.04 amd64 | Supported target; deb lifecycle now runs on every push; opt-in service crypto provider validated on real systemd |
| Windows x64 (Server 2025 VM) | **Preview.** Installer lifecycle 18/18; unsigned |
| macOS 15 arm64 (VM) | **Preview.** Package lifecycle 16/16; unsigned, not notarized |
| macOS 15 x86_64 (VM) | **Experimental.** Source-built provider; lifecycle 16/16; requires macOS 15+ |
| Windows ARM64, Windows 10/11 desktop, macOS 13/14 | Not validated |

By the definition of done, Windows and macOS are not yet "supported": **Windows now passes reboot recovery on real hardware**; signing and (for macOS) a real-device reboot test remain open, along with maintainer approval.

## 8. Remaining security risks

1. API authentication is opt-in. Without it, any local user can read telemetry (loopback only).
2. Keys are readable by root/Administrator and the service account by design; there are no hardware-backed keys.
3. `install.sh` from `main` is unverified (SW-2026-013). Use packages.
4. Legacy shell engine and modules remain in the tree (report-only, not installed as services).
5. Unsigned packages can be substituted unless checksums are verified out of band.
6. The composite-signature and sealed formats are SYSWATCH-specific.
7. Enabling the Linux provider and building the Intel package fetch build tooling that is not hash-pinned (pip PEP 517 limitation).

## 9. Release blockers

| Gate | Status |
|---|---|
| Windows Authenticode signing | **Needs owner action:** add `SYSWATCH_SIGN_PFX_BASE64` / `SYSWATCH_SIGN_PFX_PASSWORD`; CI then signs and verifies. Not faked |
| macOS Developer ID signing + notarization | **Needs owner action:** add the eight `APPLE_*` secrets (see release checklist); CI then signs, notarizes, staples and assesses. Not faked |
| First real signing run | Open: the signing code has never executed; expect fixes (e.g. hardened-runtime entitlements) |
| Reboot recovery (Windows) | **PASSED** on real Windows 11 24H2 (2026-12-12): auto-start as LocalService + evidence survived a full restart |
| Reboot recovery (macOS) | Open: needs a real Apple device |
| Signed release tag + provenance attestation for Windows/macOS assets | Open: extend `release.yml` after signing works |
| Maintainer review/approval of PR #53 | Open |

Resolved since the first audit round: independent artifact re-verification, dashboard browser testing, Linux service-side encryption, local API authentication, protected-state key separation, and the macOS Intel build (experimental).

## 10. Exact next actions

1. Review and merge PR #53 (CI green).
2. Buy or obtain an Authenticode code-signing certificate and an Apple Developer Program membership. Add the secrets listed in `docs/release/RELEASE_CHECKLIST.md`, run the workflow, and fix anything the first real signing or notarization run reports.
3. ~~Run the Windows reboot test~~ — **done** (real Windows 11, 2026-12-12). Still run it on a real Mac.
4. Extend `release.yml` to attach the signed Windows/macOS assets with provenance to a `vX.Y.Z` release, as a pre-release until the reboot test passes.
5. Optionally pin the PEP 517 build tooling for the Intel and Linux-provider paths, then promote the Intel build from experimental to preview.

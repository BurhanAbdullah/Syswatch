# SYSWATCH Final Security and Release Audit

| | |
|---|---|
| Branch | `audit/security-crypto-platforms` (base `main@fcc3156`; pre-change state preserved on `backup/pre-audit-2026-12-11`) |
| Evidence commit | `46992e4` (all six CI workflows green). Later commits on the branch change only documentation and benchmark data |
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

## 2. Files modified

89 files changed against the base, 7,007 insertions and 1,301 deletions; 1,140 of the deletions are the removed developer `integrity.db`. New runtime modules: `syswatch/security/*`, `platform_runtime.py`, `platform_macos.py`, `windows_service.py`, `macos_app.py`. Modified runtime: `causal_engine.py`, `behavioral_baseline.py`, `filesystem_behavior.py`, `api/server.py`, `api/cli.py`, `platform_windows.py`, `windows_app.py`, `server/server.py`, `core/response_engine.sh`, `bin/syswatch`, `install.sh`/`build_deb.sh` (signal wrapper only), `web/index.html`. `git log backup/pre-audit-2026-12-11..audit/security-crypto-platforms` lists focused commits.

## 3. Tests executed (exact commands and counts)

| Where | Command | Result |
|---|---|---|
| Baseline, before changes (local) | `python -m pytest -q` | 143 passed |
| Final (local Linux, Python 3.13) | `python -m pytest -q` | **400 passed, 9 skipped** (skips: Windows/macOS-only live tests) |
| Final (local) | `bash scripts/validate_cli_contract.sh` | passed |
| CI `ubuntu-24.04` Linux full regression (job 150144527678) | `pip install --require-hashes -r requirements-crypto.txt; python -m pytest -q -rs; validate_cli_contract.sh` | **400 passed, 9 skipped**; contract passed |
| CI crypto + adapters, `ubuntu-24.04` (150144527796) | `pytest tests/cryptography tests/windows tests/macos tests/security/test_dependency_boundary.py` | 213 passed, 9 skipped |
| CI crypto + adapters, `windows-2025` (150144527923) | same | 211 passed, 11 skipped |
| CI crypto + adapters, `macos-15` arm64 (150144527774) | same | 216 passed, 6 skipped |
| CI Windows installer job (150144527898) | `pytest tests/windows tests/cryptography` | 200 passed, 8 skipped |
| CI Windows lifecycle (same job) | `tests\windows\lifecycle.ps1` on installed v0.9.0 → v0.9.1 | **18 / 18 checks passed** |
| CI macOS lifecycle (150144527261) | `sudo bash tests/macos/lifecycle.sh` on installed v0.9.0 → v0.9.1 | **16 / 16 checks passed** |
| CI `security.yml` | pip-audit (4 requirement sets), bandit `-ll -ii`, `scripts/scan_secrets.py` | 0 known vulnerabilities reported; 0 bandit medium+; 0 secret findings |
| CI existing workflows | CI, validation, hardening, Windows validation | all success on `46992e4` |

Lifecycle checks proven on real VMs. **Windows:** clean install; LocalService identity (process owner verified); privileges; native metrics/processes/network/filesystem/crypto; loopback listener and Host 403; ACL; restart; stop; start; SCM crash recovery; DPAPI key and selftest; file encryption; encrypted state written by an Administrator and read by the service; persistence across restart; upgrade with identity, keys and evidence preserved; uninstall preserving data; reinstall; purge. **macOS:** the same set, plus ownership modes, root-managed group-readable keys, Keychain backend, and fail-closed after the upgrade replaced the plist.

Defects found only by real-OS testing (all fixed): Windows `os.fchmod`; PowerShell/CIM returning no processes as LocalService; Windows PowerShell 5.1 mangling sc.exe `binPath=` quotes; Inno Setup reporting success on a failed service start; Python ≥ 3.12.4 owner-only ACL on `mkdir(0o700)` locking the service out of its keys; `$PSScriptRoot` empty in PS 5.1 `param()` defaults; launchd bootstrap error 5 after bootout.

## 4. Unexecuted tests and why

- **Reboot recovery** (Windows, macOS): CI VMs cannot reboot mid-job. Auto-start configuration and crash restart are tested; a real reboot is not.
- **Windows 10/11 desktop editions, Windows ARM64, macOS 13/14, physical hardware:** no such runners were used.
- **macOS x86_64:** not built (no wheel for the cryptography dependency).
- **Dashboard rendering across browsers and screen sizes:** only HTTP/CSP/content checks; no browser automation was run.
- **Linux systemd lifecycle with these changes:** the existing `hardening`/`validation` workflows passed. The full Ubuntu VM install → upgrade → purge release gate in `release.yml` runs only on tags and was not triggered.
- **Independent re-download and re-hash of CI artifacts:** the artifact storage host is blocked from this workspace. Checksums were computed on the build runners only.
- **Penetration testing:** none performed. **ML-KEM decapsulation ACVP vectors** (expanded keys) and **encapsulation KATs:** not supported by the library API (see POST_QUANTUM_CRYPTOGRAPHY.md).
- **Low-end/high-end hardware benchmarks:** only one development VM and shared CI runners.

## 5. Build artifacts (unsigned, workflow run 48830841006, retention 30 days, not published)

| Artifact | SHA-256 (computed on runner) |
|---|---|
| `SYSWATCH-Setup-x64.exe` (= 0.9.0 build) | `1b2140fd73ccd332673d498dcf399e612eb22f335362dfb1dd7e2ae6be131b3b` |
| `SYSWATCH-Setup-x64-0.9.1.exe` (upgrade test) | `2f285c307e09e92d657a9b855fd24581d99bd09be3fcfd88f4c75e638c4c5ac9` |
| `SYSWATCH-Windows-x64.zip` | `1a9db5dfa920cdf107750210550e0cb38f5b365c2220dc3a812dfd243666a62d` |
| `SYSWATCH-Windows-x64.sbom.cdx.json` | `c42f0cc270aec9edd00acc037658962255085b4c0c35e0542fa4ff7ccd613a1c` |
| `SYSWATCH-macOS-arm64.pkg` (= 0.9.0 build) | `299fcc7ff21fe4f8cc177301aa39a4b6bfc063fd08cc282ba36c3142d8c6a823` |
| `SYSWATCH-macOS-arm64-0.9.1.pkg` (upgrade test) | `b0da6f51102e19f7eac5e48960cb06e9f3919287262339add766c1387ec1f713` |
| `SYSWATCH-macOS-arm64.sbom.cdx.json` | `da7969f7f3456ac6b3201e0c16b51374a6bb45c6db1a24c611ee87d24d796611` |

Each artifact upload includes `SHA256SUMS.txt` and `build-manifest.json` (commit, workflow, run id, runner, `signed: false`, `notarized: false`). **No build provenance attestation** was generated for these test builds; attestation belongs to the release workflow after its gates pass. Windows builds are not byte-reproducible yet (the ZIP and installer embed timestamps). The existing one-file Windows console build keeps its reproducibility gate.

## 6. Cryptography actually implemented

AES-256-GCM, ChaCha20-Poly1305, X25519, Ed25519, ML-KEM-768 (FIPS 203), ML-DSA-65 (FIPS 204), X-Wing hybrid KEM, HKDF-SHA256, SHA3-256/SHAKE256, scrypt; provider pyca/cryptography 51.0.1 (OpenSSL 4.1.1 bundled in the wheel, as recorded by CI). **Not implemented:** SLH-DSA, ML-KEM-1024, ML-DSA-87. **Not claimed:** FIPS 140 validation, quantum-proof security.

## 7. Platform support actually validated

| Platform | Status |
|---|---|
| Ubuntu 24.04 amd64 | Existing supported target; regression suite green; Linux behaviour unchanged except the security fixes. The service has **no** crypto provider |
| Windows x64 (Server 2025 VM) | **Preview.** Installer lifecycle validated in CI; unsigned |
| macOS 15 arm64 (VM) | **Preview.** Package lifecycle validated in CI; unsigned, not notarized |
| macOS x86_64, Windows ARM64, Windows 10/11 desktop, macOS 13/14 | Not validated |

Per the definition of done, no new platform is marked "supported". Both previews meet every technical criterion except signing and reboot testing.

## 8. Remaining security risks

1. No API authentication (local users can read telemetry); loopback-only.
2. Keys are readable by root/Administrator and by the service account by design; no hardware-backed keys (TPM/Secure Enclave).
3. Protected-state HMAC key still sits next to its state (SW-2026-007).
4. `install.sh` from `main` is unverified (SW-2026-013).
5. Legacy shell engine and modules remain in the tree (report-only now, not installed as services).
6. Unsigned packages are vulnerable to substitution unless checksums are verified out of band.
7. The composite-signature and sealed formats are SYSWATCH-specific (not interoperable standards).
8. Linux service-side encryption is unavailable.

## 9. Release blockers

| Gate | Status |
|---|---|
| Windows Authenticode signing | **Blocked**: no certificate configured. Not faked |
| macOS Developer ID signing + notarization + stapling | **Blocked**: no Apple Developer credentials. Not faked |
| macOS x86_64 package | **Blocked**: no upstream wheel |
| Reboot recovery test | Open |
| Signed release tag, provenance attestation, independent artifact re-verification | Open (release workflow) |
| Independent review/approval of this audit | Open: required before any publication |

## 10. Exact next actions

1. Review and merge the PR from `audit/security-crypto-platforms` after maintainer review (CI is green).
2. Obtain an Authenticode certificate and an Apple Developer ID; add them as protected CI secrets; add signing and notarization steps gated on their presence.
3. Add a reboot test (self-hosted or nested-virtualization runner) and a browser rendering test (Playwright) for the dashboard.
4. Migrate the protected-state HMAC key to the key ring; add API token authentication for local multi-user hosts.
5. Decide the Linux provider strategy (bundled venv in the deb vs. distro `python3-cryptography` ≥ 47).
6. Extend `release.yml` to build, attest and publish Windows/macOS assets only after the lifecycle and signing gates pass.

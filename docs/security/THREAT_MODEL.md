# SYSWATCH Threat Model

Scope: the SYSWATCH monitoring service, CLI, local API and dashboard, the key ring, and the Linux, Windows and macOS installers on the `audit/security-crypto-platforms` branch.

## Assets

| Asset | Why it matters |
|---|---|
| Causal evidence (`agent_state.json`) and baselines | Investigation record; may contain process names, ports, paths, free-text details |
| Encryption and identity keys (key ring) | Confidentiality of encrypted evidence and exports; authenticity of signatures |
| Host availability | SYSWATCH must never disrupt the host it monitors |
| Integrity of the installed code | A tampered agent would report false results |
| Telemetry (process, socket, interface data) | Reconnaissance value to a local attacker |

## Actors and trust boundaries

```
 remote network ──X── (no listener off loopback; refused at startup)
 local user (unprivileged) ── loopback HTTP API (read-only telemetry, Host/Origin checks, no auth)
 browser on this host ── same API; DNS-rebinding and cross-origin POST blocked
 operator (root/Administrator) ── installer, `syswatch crypto` key administration, service control
 service account (syswatch / NT SERVICE\SYSWATCH / _syswatch) ── reads keys, writes state/logs only
 supply chain ── GitHub Actions, PyPI (hash-pinned provider), PyInstaller, Inno Setup
```

## Threats and controls

| # | Threat (STRIDE) | Control | Residual risk |
|---|---|---|---|
| T1 | Remote attacker reaches the API (I, E) | Loopback-only bind enforced in code on every platform (`validate_bind`); Windows lifecycle test checks the listener address | Remote management unsupported; use an SSH tunnel |
| T2 | Malicious web page drives the API via DNS rebinding or CSRF (S, T) | Host allowlist, Origin check on POST, CSP `frame-ancestors 'none'` | None known |
| T3 | Local unprivileged user reads telemetry (I) | Opt-in bearer token (`SYSWATCH_API_TOKEN_FILE`) on every `/api/*` route except health; constant-time compare; unsafe or missing token file stops the service from starting | Off by default (single-user hosts). Without it, the Linux data exposed is mostly already in `/proc` |
| T4 | Monitoring code mutates the host (D) | Response engine is report-only; containment only through the authorization broker; tests assert no `sudo`/`ufw`/`kill` | Legacy scripts remain in the tree (not installed as services) |
| T5 | Evidence tampering or loss through concurrent writers, corruption or symlinks (T, D) | Locked atomic writes, quarantine of corrupt state, symlink refusal, bounded sizes | Root can still alter evidence |
| T6 | Offline theft of evidence (disk image, backup copy) (I) | Opt-in AES-256-GCM state encryption; key kept outside the state directory | Encryption is opt-in. A host compromise exposes the key |
| T7 | Key theft by another local user (I) | Linux/macOS: root-owned 0750/0640 directories readable only by the service group. Windows: DPAPI plus an ACL limited to SYSTEM, Administrators and the service SID | Root/Administrator and the service account can read keys |
| T8 | Key loss (A) | scrypt-wrapped backups; rotation keeps retired keys for decryption | Losing the backup password loses the backup |
| T9 | Ciphertext manipulation, downgrade, or cross-context replay (T) | Authenticated header (version, algorithm, key id), caller context in AAD, negotiation refuses classical-only results by default | None known |
| T10 | Harvest-now-decrypt-later against sealed exports (I) | X-Wing hybrid KEM (ML-KEM-768 + X25519) | Depends on ML-KEM's security assumptions |
| T11 | Forged exports or signatures (S) | Composite Ed25519 AND ML-DSA-65 signature; recipient pins the signer key | Public-key distribution is out of band (fingerprint check) |
| T12 | Privilege escalation through the service (E) | Linux: systemd sandbox, no capabilities. Windows: LocalService, per-service SID, only `SeChangeNotifyPrivilege`. macOS: dedicated `_syswatch` account | Vulnerabilities in the Python runtime |
| T13 | Root-owned files written into service state lock the service out (D) | Signal bridges drop to the service account | — |
| T14 | Malicious or compromised dependency (T, E) | Stdlib-only runtime, with one hash-pinned exception (`cryptography`) confined to `syswatch/security`; pip-audit; SBOMs; pinned action SHAs | Upstream compromise of a pinned release |
| T15 | Tampered installer or package (T) | SHA-256 checksums, build manifest, provenance in the release workflow | **Packages are unsigned and not notarized**: a release gate |
| T16 | Log or terminal injection through signal details (T) | Control characters stripped, length bounded, signal types restricted to `[a-z0-9_]` | — |
| T17 | Memory exhaustion via the legacy collector (D) | Loopback only, 16 KiB bodies, bounded history | — |

## Out of scope / not claimed

Kernel-level tamper resistance, protection from root/Administrator, Endpoint Security / ETW kernel telemetry, penetration testing (none was performed), FIPS 140 validation, and "quantum-proof" security.

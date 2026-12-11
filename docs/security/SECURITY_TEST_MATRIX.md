# Security Test Matrix

"CI" means a GitHub-hosted runner in `.github/workflows/platforms.yml` or `security.yml`. "Local" means executed in this branch's development workspace (Linux x86_64). Exact counts per run are in the final audit report.

| Area | Test | Where | Linux | Windows | macOS |
|---|---|---|---|---|---|
| Static analysis | bandit, medium+ severity and confidence = 0 | `security.yml` | CI | — | — |
| Dependency audit | pip-audit: dev, release-audit, Windows build, hash-pinned crypto provider | `security.yml`, `platforms.yml` | CI | CI | CI |
| Secret scanning | `scripts/scan_secrets.py` on all tracked files; key-ring files forbidden | `security.yml` | CI | — | — |
| Dependency boundary | stdlib-only runtime except `syswatch/security` → `cryptography`; service starts without the provider | `tests/security/test_dependency_boundary.py` | CI | CI | CI |
| Network exposure | non-loopback bind refused; untrusted Host → 403; listener loopback-only | audit tests, lifecycle scripts | CI | CI (installed service) | CI (installed daemon) |
| Host mutation | response engine never invokes privileged tools | `test_audit_fixes.py` | CI | n/a | n/a |
| Injection | signal type allowlist; control-character stripping; collector schema; key-id traversal | `test_audit_fixes.py`, `test_keystore.py` | CI | CI | CI |
| Path traversal / symlinks | symlinked state, symlinked key file, planted temp symlink | audit + keystore tests | CI | n/a (POSIX) | CI |
| Permissions | key files 0600 / 0640 group mode, world-readable refused, writable dir refused; Windows ACL; macOS ownership | keystore tests, lifecycle scripts | CI | CI | CI |
| Race conditions | concurrent evidence writers; concurrent key rotation | audit + keystore tests | CI | CI | CI |
| Tampering | envelope fields, tag, nonce, key id, algorithm swap; backups; keyring checksum; sealed blobs; signatures | `tests/cryptography` | CI | CI | CI |
| Fail-closed | encrypted state without a key/codec; wrong key; tampered state preserved | `test_state_encryption.py`, macOS upgrade | CI | CI | CI |
| Authentication (crypto) | composite AND-verification; pinned signer; untrusted signer rejected | `test_pq_protocols.py` | CI | CI | CI |
| Known answers | GCM TC16, RFC 8439, ACVP ML-KEM/ML-DSA, X-Wing draft | `tests/cryptography` | CI | CI | CI |
| Cross-platform interop | committed envelope + sealed fixtures decrypt on every OS | `test_aead_envelope.py`, `test_pq_protocols.py` | CI | CI | CI |
| Privilege model | service account identity and privileges | lifecycle scripts | existing Ubuntu systemd gate | CI | CI |
| API access control | — (no auth by design; loopback-only) | — | — | — | — |
| Penetration testing | **not performed** | — | — | — | — |

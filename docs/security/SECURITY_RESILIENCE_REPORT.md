# Security & Resilience Test Report

Date: 2026-12-13. Commit: `364cfd2` plus the body-size guard added in this change.
Run by Claude in a Linux container against the real built server and crypto provider.

**Scope and honesty note.** These are real, repeatable tests, not a marketing claim. This is **not**
a third-party penetration test, and no software — SYSWATCH included — is "unbreakable," "quantum-proof,"
or immune to spyware that attacks the operating system itself. SYSWATCH is a loopback-only local tool,
so classic network DDoS does not apply; what is tested below is the relevant local analogue
(flooding, oversized/malformed input, abuse) plus the cryptographic guarantees.

## 1. Automated security suite
| Check | Result |
|---|---|
| Full test suite (`pytest -q`) | 422 passed, 17 skipped |
| Security + adversarial + crypto subset | 281 passed |
| Static analysis (`bandit -ll -ii`, medium+ severity & confidence) | 0 findings |
| Dependency audit (`pip-audit`, hash-pinned provider) | No known vulnerabilities |
| Secret scan (all tracked files) | 0 findings |

## 2. Live abuse / "DDoS" analogue (loopback flood)
Server started on loopback; hit with concurrent and malformed traffic.

| Attack | Result |
|---|---|
| 3,600 concurrent requests (60 threads x 60) | Served 3,594/3,600; **process stayed alive and healthy**. 6 client-side timeouts under a 2-vCPU load (performance, not a crash). ~137 req/s; median 281 ms. |
| Forged `Host: evil.example.com` (DNS-rebind) | **403 Forbidden** |
| Cross-origin `Origin: evil` on POST (CSRF) | **403 Forbidden** |
| Path traversal `GET /../../../../etc/passwd` | **404** (static file map is fixed, not filesystem-backed) |
| Oversized POST body (`Content-Length: 999999999`) | Before: accepted (body never read, so no memory blow-up). **Now: 413 Request body too large** (new bounded-body guard, with a regression test). |
| Malformed `Content-Length` | **400** |
| Slow/partial connection held open | Other requests unaffected; server stayed healthy. |

Network exposure itself is minimised: the server **refuses to bind any non-loopback address** at
startup, so there is no network-facing surface to flood from another host.

## 3. Cryptography / "quantum" verification
A real quantum attack cannot be run; the verifiable guarantees are that the standardised
post-quantum algorithms are implemented correctly and that tampering is rejected.

| Check | Result |
|---|---|
| Crypto selftest (AES-256-GCM round-trip, context binding, tamper rejection) | ok |
| X-Wing (ML-KEM-768 + X25519) encapsulate/decapsulate + tamper changes secret | ok |
| Composite Ed25519+ML-DSA-65 signature verify + reject modified message | ok |
| Official NIST ACVP (ML-KEM-768, ML-DSA-65) + X-Wing draft known-answer vectors | 81 vectors pass |

"Quantum-resistant" means the data-in-transit key exchange uses NIST PQC (ML-KEM); bulk data uses
AES-256 (already strong against quantum search). This is readiness, not a guarantee of immunity.

## 4. What this does NOT prove
- No independent/third-party penetration test has been performed.
- Tamper resistance = detection + fail-closed at startup, not prevention; admin/root can modify any
  client-side software.
- No claim of universal malware detection, EDR certification, or immunity to OS-level spyware.

## Reproduce
`python -m pytest -q`; `python -m bandit -r syswatch -ll -ii`; `python -m pip_audit --require-hashes -r requirements-crypto.txt`;
`python scripts/scan_secrets.py`; `python syswatch/api/cli.py crypto selftest`.

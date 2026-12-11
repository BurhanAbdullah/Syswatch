# Post-Quantum Cryptography

> SYSWATCH is being developed with post-quantum cryptographic readiness. Specific algorithms and capabilities are documented by release. No software can be guaranteed quantum-proof or immune to compromise.

## Standards and references

- FIPS 203: ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism), August 2024
- FIPS 204: ML-DSA (Module-Lattice-Based Digital Signature Algorithm), August 2024
- FIPS 205: SLH-DSA, evaluated and **not implemented** (see below)
- X-Wing hybrid KEM: draft-connolly-cfrg-xwing-kem (IRTF CFRG), with the security proof in IACR ePrint 2024/039. Interoperability is verified against the draft's official test vectors (editor's copy at commit `984c2f7a`)
- RFC 7748 (X25519), RFC 8032 (Ed25519), RFC 5869 (HKDF), RFC 7914 (scrypt)

## What is implemented (and tested)

| Purpose | Algorithm | Where |
|---|---|---|
| Post-quantum key establishment | **X-Wing** = ML-KEM-768 + X25519, SHA3-256 combiner | `pq.xwing_*`, sealed export |
| Pure PQ KEM | ML-KEM-768 | Primitive and negotiation only |
| Post-quantum signatures | **ML-DSA-65** (pure, with context string) | `pq.mldsa65_*` |
| Hybrid signatures (default) | **Ed25519 + ML-DSA-65**, AND-composition | `pq.CompositeSigner`, `syswatch crypto sign/verify`, sealed export |
| Bulk encryption | AES-256-GCM, never ML-KEM | envelope, sealed export |

ML-KEM is key establishment, not encryption. ML-DSA is a signature, not encryption. Post-quantum algorithms do nothing against a compromised endpoint, stolen keys, malware or weak authentication.

### X-Wing construction (not an ad hoc concatenation)

```
expanded = SHAKE256(sk, 96);  (ML-KEM-768 dk, ek) = KeyGen_internal(expanded[0:64]);  x = expanded[64:96]
ss = SHA3-256(ss_MLKEM || ss_X25519 || ct_X25519 || pk_X25519 || "\.//^\")
```

The X-Wing combiner is IND-CCA secure if either component is. It relies on ML-KEM's ciphertext binding, which is why ct_M is not hashed. Implicit rejection comes from FIPS 203: a modified ML-KEM ciphertext yields an unrelated secret, which the tests confirm. The X25519 component additionally rejects degenerate points (an OpenSSL behaviour; X-Wing does not require it).

### Sealed export (`SWS1`)

```
header = "SWS1" | v1 | kem=X-Wing | sig (0 or composite) | SHA-256(recipient pk)
key    = HKDF-SHA256(ss, info = "SYSWATCH sealed export v1\0" || header || ct_kem)
body   = header || ct_kem || nonce || AES-256-GCM(key, nonce, data, aad = header || ct_kem)
signed = body || signer_pk || CompositeSign(body, ctx = "syswatch/sealed/v1")
```

Without a pinned signer (`open --signer bundle.json`), a signature proves integrity but **not origin**: an attacker can re-sign the body with their own key. Pin the signer whenever origin matters.

### Composite signature

`m' = "SYSWATCH-COMPOSITE-SIG-V1\0" || len(ctx) || ctx || SHA-512(message)`. Ed25519 signs m', and ML-DSA-65 signs m' with context `SYSWATCH-COMPOSITE`. Both signatures must verify. The construction is modelled on draft-ietf-lamps-pq-composite-sigs but is **not wire-compatible** with it: it is a versioned SYSWATCH-internal format.

## Library and version

pyca/cryptography 51.0.1 (`mlkem`, `mldsa`, `x25519`, `ed25519`, `hkdf` from the bundled OpenSSL; CI records the exact OpenSSL build). No lattice cryptography is implemented in SYSWATCH. Support is checked at runtime (`backend.mlkem_supported()`, `mldsa_supported()`), and the code raises `CryptoUnavailable` instead of degrading silently.

## Sizes (bytes, measured)

| Item | Size |
|---|---|
| ML-KEM-768 public key / ciphertext | 1184 / 1088 |
| X-Wing secret (seed) / public key / ciphertext / shared secret | 32 / 1216 / 1120 / 32 |
| ML-DSA-65 public key / signature | 1952 / 3309 |
| Composite public key / signature | 1984 / 3373 |

## Performance

Measured medians are in `results/benchmarks/`: `crypto-linux-x86_64.json` from the development VM and `crypto-ci-*.json` from the Ubuntu, Windows and macOS CI runners. On the 2-vCPU Intel Xeon @ 2.30 GHz development VM: X-Wing encapsulate 96 µs, decapsulate 157 µs; ML-DSA-65 sign 142 µs, verify 38 µs; composite sign 263 µs, verify 136 µs. Results from different machines are not comparable.

## Known-answer tests

| Vectors | Source | Count |
|---|---|---|
| ML-KEM-768 keyGen | NIST ACVP-Server `ML-KEM-keyGen-FIPS203` | 25 |
| ML-KEM-768 encapsulation-key check (valid and invalid) | NIST ACVP `ML-KEM-encapDecap-FIPS203` | 10 |
| ML-DSA-65 keyGen | NIST ACVP `ML-DSA-keyGen-FIPS204` | 25 |
| ML-DSA-65 sigVer, external/pure (accept and reject) | NIST ACVP `ML-DSA-sigVer-FIPS204` | 15 |
| X-Wing keygen + decapsulation (covers ML-KEM-768 decapsulation) | X-Wing draft test vectors | 3 |

The commit, path and licence of every fixture are recorded in `tests/cryptography/vectors/*.json`.

Not covered by KATs: ML-KEM decapsulation with ACVP's expanded decapsulation keys, because pyca loads ML-KEM private keys only from seeds. The C2SP/CCTV intermediate vectors were not vendored because their licence was unclear. Encapsulation can't be KAT-tested either, because the library does not accept injected randomness. These paths are covered by round-trip, implicit-rejection and X-Wing vectors instead.

## Security assumptions

Module-LWE hardness (ML-KEM, ML-DSA); X25519 CDH in the random-oracle model (X-Wing); SHA3/SHAKE as random oracles; AES-256-GCM with unique nonces; keys stored as described in KEY_MANAGEMENT.md.

## SLH-DSA (FIPS 205): not implemented

pyca/cryptography 51.0.1 does not expose SLH-DSA, and SYSWATCH will not write its own. Hash-based signatures would be justified mainly for long-lived release-signing roots. That decision belongs with release signing (see the release checklist), not with per-host evidence.

## Compatibility and limitations

- Validated on Linux x86_64, Windows x64 (windows-2025) and macOS arm64 (macos-15) in CI, with cross-platform fixtures. The same envelope and sealed blob decrypt on all three.
- **macOS Intel: experimental.** There is no upstream x86_64 wheel; CI builds the provider from source against OpenSSL 3.5.10 and passes all tests.
- **Linux service:** opt-in provider via `scripts/linux_crypto.sh`; the default `/usr/bin/python3` service has no PQ provider.
- **No FIPS 140 validation.** The OpenSSL module bundled in the wheel is not a validated module deployment.

## Migration

See [POST_QUANTUM_MIGRATION.md](POST_QUANTUM_MIGRATION.md).

# Encryption Architecture

## What is encrypted, and what is deliberately not

| Data | Decision | Reason |
|---|---|---|
| Causal evidence state | **Opt-in** AES-256-GCM (`SYSWATCH_STATE_ENCRYPTION=aes-256-gcm`) | Contains free-text details. Must stay readable by the service, so the key must be reachable by the service account |
| Exported diagnostic reports / evidence files | `syswatch crypto encrypt` (key ring) or `syswatch crypto seal` (to a recipient's post-quantum public key) | Leave the host; most exposed |
| Key backups | Always encrypted (scrypt → AES-256-GCM) | Contain every key |
| Live telemetry (API responses) | Not encrypted | Loopback only. Remote access is unsupported |
| Behavioural/filesystem baselines | Not encrypted (yet) | Low sensitivity; the codec can be applied the same way |
| Licence, integrity manifest | Not encrypted | Public, signed or hashed |
| API credentials / tokens | None exist | The API has no credentials to protect |

## Envelope format `SWE1` (`syswatch/security/aead.py`)

```
"SWE1" | version=0x01 | alg (0x01 AES-256-GCM, 0x02 ChaCha20-Poly1305) | key_id[16] | nonce[12] | ciphertext || tag[16]
AAD = header[0..33] || "ctx" || u16(len(context)) || context
```

- **Authenticated header.** Version, algorithm and key id cannot be swapped without failing authentication (tested by swapping each field).
- **Context binding.** Every use passes a domain separator, e.g. `syswatch/agent-state/v1` or `syswatch/file/v1`. A ciphertext cannot be replayed across purposes (tested).
- **Nonces.** 96-bit nonces from the OS CSPRNG, fresh for every message. Uniqueness was tested over 50,000 encryptions. Random nonces are safe for up to 2³² messages per key (NIST SP 800-38D). The 90-day rotation policy and SYSWATCH's write rates stay far below that.
- **Failure behaviour.** `DecryptionError` is raised. Plaintext is never returned partially, and there is no plaintext fallback. An encrypted state file that cannot be decrypted makes the engine refuse to start. The file is left untouched, and `/api/agent` reports `level: UNKNOWN` with an error.
- **Limits.** 256 MiB per message; the context must be 1–255 bytes.
- **Migration.** A *legacy plaintext* state file, one without the `SWE1` magic, is read once and rewritten encrypted when encryption is first enabled. That migration path is not a fallback after a failed decryption.

## Library

pyca/cryptography **51.0.1** (bundled OpenSSL), hash-pinned in `requirements-crypto.txt`. No primitive is implemented in SYSWATCH. Known-answer tests verify the provider: GCM specification test case 16 (AES-256) and RFC 8439 §2.8.2 (ChaCha20-Poly1305).

The rest of the runtime stays standard-library only. CI (`security.yml`, `tests/security/test_dependency_boundary.py`) allows `cryptography` imports **only** under `syswatch/security/`, and verifies that the service still starts when the provider is missing.

## Key management

See [KEY_MANAGEMENT.md](KEY_MANAGEMENT.md). Summary: random 256-bit keys with random 128-bit identifiers, and statuses active → retired → revoked. OS-specific protection: file permissions on Linux, DPAPI on Windows, Keychain Services on macOS for interactive users, and root-owned group-readable files for the macOS daemon. The key directory must not be inside the state directory (enforced).

## Platform availability (validated)

| Platform | Provider available to the service | State encryption validated |
|---|---|---|
| Windows x64 (installer) | Yes (bundled) | Yes: written by an Administrator, decrypted by the LocalService service via machine-scope DPAPI (`tests/windows/lifecycle.ps1`) |
| macOS arm64 (pkg) | Yes (bundled) | Yes: root-managed key, `_syswatch` daemon (`tests/macos/lifecycle.sh`) |
| Linux (deb / install.sh) | Opt-in: `sudo scripts/linux_crypto.sh enable [--state-encryption]` (hash-pinned venv via systemd drop-in). The default service uses `/usr/bin/python3`, whose distro `python3-cryptography` 41.x lacks ML-KEM/ML-DSA | Yes, on real systemd (`tests/linux/crypto_service_lifecycle.sh`): bridge-written encrypted state read by the service; disable fails closed |
| macOS x86_64 (experimental) | Yes (provider built from source) | Yes, same 16-check lifecycle on `macos-15-intel` |

## Backup and recovery

```
syswatch crypto backup export keys.bak      # prompts for a password (≥ 12 chars), or reads SYSWATCH_BACKUP_PASSWORD_FILE
syswatch crypto backup import keys.bak      # idempotent; refuses id collisions with different material
```

The backup is scrypt (n=2¹⁷, r=8, p=1, 16-byte salt) → AES-256-GCM, with every header field authenticated. Weaker KDF parameters are refused on import. Store the backup offline and separately from both the data and the password.

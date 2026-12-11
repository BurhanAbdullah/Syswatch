# Post-Quantum Migration and Rollback

## Algorithm identifiers

| Id | Name | Class |
|---|---|---|
| 0x01 | X-Wing (ML-KEM-768 + X25519) | Hybrid PQ KEM (default) |
| 0x02 | ML-KEM-768 | Pure PQ KEM |
| 0x11 | ML-DSA-65 | PQ signature |
| 0x12 | Ed25519+ML-DSA-65 | Hybrid signature (default) |
| 0x13 | Ed25519 | Classical; verification of legacy data only |
| 0x21 | AES-256-GCM | AEAD |

Envelope algorithm bytes (`SWE1`) are separate: 0x01 AES-256-GCM, 0x02 ChaCha20-Poly1305. Every format carries a version byte. Unknown versions and identifiers are rejected, never guessed.

## Negotiation and downgrade policy

`pq.negotiate(local_preference, peer_supported, require_post_quantum=True)` picks the first locally preferred algorithm the peer supports. With the default policy, a classical-only result raises an error instead of silently downgrading. `require_post_quantum=False` must be an explicit, reviewed choice.

## Migration steps for an installation

1. Upgrade to a build whose `syswatch crypto status` reports `post_quantum_ready: true`.
2. `syswatch crypto identity create` generates X-Wing, Ed25519 and ML-DSA-65 identity keys.
3. `syswatch crypto identity export-public me.pub.json`. Distribute it and confirm the `sha256` fingerprints out of band.
4. Exports for that recipient: `syswatch crypto seal --to recipient.pub.json --sign report.json report.sealed`.
5. Data at rest stays on AES-256-GCM (already quantum-resistant at 256-bit key length against Grover). Rotate the AEAD key with `keys rotate`; there is nothing to re-encrypt.

## Rollback

- Older builds cannot read `SWS1` sealed exports. Keep the building version until recipients have upgraded.
- The rollback for signing is to verify only the Ed25519 component, but the composite format deliberately has no "either" mode. Rolling back means producing new classical signatures, not weakening the verification of existing ones.
- Key rings are forward and backward compatible within `format: 1`. A future `format: 2` must include an explicit migration command, and the old metadata must be kept until the migration is verified.

## Future work (tracked, not claimed)

- Parameter agility: ML-KEM-1024 / ML-DSA-87 for long-term roots
- SLH-DSA release-signing root once a maintained provider exposes it
- Signed audit-log checkpoints using the composite signer
- Interoperability with standardized composite and hybrid formats once they are finalized (draft-ietf-lamps-pq-composite-sigs, X-Wing RFC)

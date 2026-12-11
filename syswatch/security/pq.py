"""Post-quantum and hybrid public-key operations.

Key establishment — X-Wing (draft-connolly-cfrg-xwing-kem), a hybrid KEM:

    expanded = SHAKE256(sk_seed, 96)
    ML-KEM-768 keypair  = KeyGen_internal(expanded[0:64])   (FIPS 203)
    X25519 secret       = expanded[64:96]                   (RFC 7748)
    ss = SHA3-256(ss_ML-KEM || ss_X25519 || ct_X25519 || pk_X25519 || "\\.//^\\")

  The combiner is the reviewed X-Wing construction (security proof in the
  X-Wing paper, IACR ePrint 2024/039): it is IND-CCA secure if *either*
  ML-KEM-768 or X25519 (as a strong Diffie-Hellman KEM) remains secure.
  We do NOT concatenate secrets ad hoc. Interoperability is verified against
  the draft's official test vectors (tests/cryptography).

Signatures — ML-DSA-65 (FIPS 204, pure mode, with a context string) and a
SYSWATCH composite ``Ed25519+ML-DSA-65``: both signatures are computed over
the same domain-separated message and BOTH must verify (AND-composition),
so forging requires breaking both schemes. The composite encoding is
modelled on draft-ietf-lamps-pq-composite-sigs but is NOT wire-compatible
with it; it is a documented, versioned SYSWATCH-internal format.

Sealed export — X-Wing -> HKDF-SHA256 -> AES-256-GCM, optionally signed with
the composite signature (sign-then-encrypt is NOT used; the signature covers
the full sealed header and ciphertext, so the recipient authenticates the
sender and the ciphertext).

ML-KEM is key establishment, not bulk encryption; ML-DSA is a signature,
not encryption. Bulk data is always encrypted with AES-256-GCM.
"""
from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import dataclass

from .errors import CryptoUnavailable, DecryptionError, FormatError, SignatureError

# ------------------------------------------------------------- registry
KEM_XWING = "X-Wing"                     # ML-KEM-768 + X25519 hybrid (default)
KEM_MLKEM768 = "ML-KEM-768"              # pure PQ; supported for negotiation only
SIG_MLDSA65 = "ML-DSA-65"
SIG_COMPOSITE = "Ed25519+ML-DSA-65"      # default signature
SIG_ED25519 = "Ed25519"                  # classical; verification of legacy data only
AEAD_AES256GCM = "AES-256-GCM"

ALGORITHM_IDS = {KEM_XWING: 0x01, KEM_MLKEM768: 0x02, SIG_MLDSA65: 0x11, SIG_COMPOSITE: 0x12, SIG_ED25519: 0x13,
                 AEAD_AES256GCM: 0x21}
ALGORITHM_NAMES = {v: k for k, v in ALGORITHM_IDS.items()}
POST_QUANTUM = {KEM_XWING, KEM_MLKEM768, SIG_MLDSA65, SIG_COMPOSITE}
DEFAULT_KEM_PREFERENCE = (KEM_XWING, KEM_MLKEM768)
DEFAULT_SIG_PREFERENCE = (SIG_COMPOSITE, SIG_MLDSA65)

XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")
XWING_SK_BYTES, XWING_PK_BYTES, XWING_CT_BYTES, XWING_SS_BYTES = 32, 1216, 1120, 32
MLKEM768_PK_BYTES, MLKEM768_CT_BYTES = 1184, 1088
MLDSA65_PK_BYTES, MLDSA65_SIG_BYTES = 1952, 3309
ED25519_PK_BYTES, ED25519_SIG_BYTES = 32, 64
COMPOSITE_PREFIX = b"SYSWATCH-COMPOSITE-SIG-V1\x00"
MAX_CONTEXT = 255


def _lib():
    try:
        from cryptography.hazmat.backends.openssl import backend
        from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem, x25519
    except Exception as exc:
        raise CryptoUnavailable("pyca/cryptography >= 47 with ML-KEM/ML-DSA support is required") from exc
    if not (backend.mlkem_supported() and backend.mldsa_supported()):
        raise CryptoUnavailable(f"backend {backend.openssl_version_text()} lacks ML-KEM/ML-DSA")
    return mlkem, mldsa, x25519, ed25519


def negotiate(local_preference, remote_supported, *, require_post_quantum: bool = True) -> str:
    """Pick the first locally preferred algorithm the peer supports.

    Downgrade protection: with ``require_post_quantum`` (default) a
    classical-only result is refused instead of silently accepted.
    """
    remote = set(remote_supported)
    for name in local_preference:
        if name in remote and name in ALGORITHM_IDS:
            if require_post_quantum and name not in POST_QUANTUM:
                continue
            return name
    raise FormatError("no mutually supported algorithm satisfies the policy")


# ------------------------------------------------------------- X-Wing KEM

def _xwing_expand(sk: bytes):
    mlkem, _, x25519, _ = _lib()
    if not isinstance(sk, (bytes, bytearray)) or len(sk) != XWING_SK_BYTES:
        raise FormatError("X-Wing secret key must be 32 bytes")
    expanded = hashlib.shake_256(bytes(sk)).digest(96)
    sk_m = mlkem.MLKEM768PrivateKey.from_seed_bytes(expanded[:64])
    sk_x = x25519.X25519PrivateKey.from_private_bytes(expanded[64:96])
    return sk_m, sk_x, sk_x.public_key().public_bytes_raw()


def _combine(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()


def xwing_public_key(sk: bytes) -> bytes:
    sk_m, _, pk_x = _xwing_expand(sk)
    return sk_m.public_key().public_bytes_raw() + pk_x


def xwing_generate() -> tuple[bytes, bytes]:
    import secrets
    sk = secrets.token_bytes(XWING_SK_BYTES)
    return sk, xwing_public_key(sk)


def xwing_encapsulate(pk: bytes) -> tuple[bytes, bytes]:
    """Return (shared_secret, ciphertext) for recipient public key ``pk``."""
    mlkem, _, x25519, _ = _lib()
    if not isinstance(pk, (bytes, bytearray)) or len(pk) != XWING_PK_BYTES:
        raise FormatError("X-Wing public key must be 1216 bytes")
    try:
        pk_m = mlkem.MLKEM768PublicKey.from_public_bytes(bytes(pk[:MLKEM768_PK_BYTES]))  # FIPS 203 modulus check
        pk_x_obj = x25519.X25519PublicKey.from_public_bytes(bytes(pk[MLKEM768_PK_BYTES:]))
    except ValueError:
        raise FormatError("invalid X-Wing public key") from None
    ss_m, ct_m = pk_m.encapsulate()
    eph = x25519.X25519PrivateKey.generate()
    ct_x = eph.public_key().public_bytes_raw()
    try:
        ss_x = eph.exchange(pk_x_obj)
    except ValueError:
        raise FormatError("X25519 component produced a degenerate shared secret") from None
    return _combine(ss_m, ss_x, ct_x, bytes(pk[MLKEM768_PK_BYTES:])), ct_m + ct_x


def xwing_decapsulate(sk: bytes, ct: bytes) -> bytes:
    _, _, x25519, _ = _lib()
    if not isinstance(ct, (bytes, bytearray)) or len(ct) != XWING_CT_BYTES:
        raise FormatError("X-Wing ciphertext must be 1120 bytes")
    sk_m, sk_x, pk_x = _xwing_expand(sk)
    ct_m, ct_x = bytes(ct[:MLKEM768_CT_BYTES]), bytes(ct[MLKEM768_CT_BYTES:])
    ss_m = sk_m.decapsulate(ct_m)  # implicit rejection on invalid ML-KEM ciphertexts (FIPS 203)
    try:
        ss_x = sk_x.exchange(x25519.X25519PublicKey.from_public_bytes(ct_x))
    except ValueError:
        raise DecryptionError("X25519 component rejected the ciphertext") from None
    return _combine(ss_m, ss_x, ct_x, pk_x)


# ------------------------------------------------------------- signatures

def _ctx(context: bytes) -> bytes:
    if not isinstance(context, (bytes, bytearray)) or len(context) > MAX_CONTEXT:
        raise FormatError("signature context must be at most 255 bytes")
    return bytes(context)


def mldsa65_public_key(seed: bytes) -> bytes:
    _, mldsa, _, _ = _lib()
    return mldsa.MLDSA65PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()


def mldsa65_sign(seed: bytes, message: bytes, *, context: bytes = b"") -> bytes:
    _, mldsa, _, _ = _lib()
    return mldsa.MLDSA65PrivateKey.from_seed_bytes(seed).sign(message, _ctx(context))


def mldsa65_verify(public_key: bytes, signature: bytes, message: bytes, *, context: bytes = b"") -> None:
    from cryptography.exceptions import InvalidSignature
    _, mldsa, _, _ = _lib()
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(public_key).verify(signature, message, _ctx(context))
    except (InvalidSignature, ValueError):
        raise SignatureError("ML-DSA-65 signature is invalid") from None


def _composite_message(message: bytes, context: bytes) -> bytes:
    ctx = _ctx(context)
    return COMPOSITE_PREFIX + bytes([len(ctx)]) + ctx + hashlib.sha512(message).digest()


@dataclass(frozen=True)
class CompositeSigner:
    ed25519_seed: bytes
    mldsa_seed: bytes

    def public_key(self) -> bytes:
        _, _, _, ed25519 = _lib()
        ed = ed25519.Ed25519PrivateKey.from_private_bytes(self.ed25519_seed).public_key().public_bytes_raw()
        return ed + mldsa65_public_key(self.mldsa_seed)

    def sign(self, message: bytes, *, context: bytes = b"") -> bytes:
        _, _, _, ed25519 = _lib()
        m = _composite_message(message, context)
        ed_sig = ed25519.Ed25519PrivateKey.from_private_bytes(self.ed25519_seed).sign(m)
        return ed_sig + mldsa65_sign(self.mldsa_seed, m, context=b"SYSWATCH-COMPOSITE")


def composite_verify(public_key: bytes, signature: bytes, message: bytes, *, context: bytes = b"") -> None:
    from cryptography.exceptions import InvalidSignature
    _, _, _, ed25519 = _lib()
    if len(public_key) != ED25519_PK_BYTES + MLDSA65_PK_BYTES or len(signature) != ED25519_SIG_BYTES + MLDSA65_SIG_BYTES:
        raise SignatureError("composite key or signature has the wrong length")
    m = _composite_message(message, context)
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(public_key[:ED25519_PK_BYTES]).verify(signature[:ED25519_SIG_BYTES], m)
    except (InvalidSignature, ValueError):
        raise SignatureError("Ed25519 component of the composite signature is invalid") from None
    mldsa65_verify(public_key[ED25519_PK_BYTES:], signature[ED25519_SIG_BYTES:], m, context=b"SYSWATCH-COMPOSITE")


# ------------------------------------------------------------- sealed export
SEALED_MAGIC = b"SWS1"
_SEALED = struct.Struct("!4sBBB32s")  # magic, version, kem id, sig id (0 = unsigned), recipient fingerprint
SEALED_VERSION = 1


def fingerprint(public_key: bytes) -> str:
    return hashlib.sha256(public_key).hexdigest()


def _sealed_key(ss: bytes, header: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"SYSWATCH sealed export v1\x00" + header).derive(ss)


def seal(recipient_pk: bytes, plaintext: bytes, *, signer: CompositeSigner | None = None) -> bytes:
    """Encrypt to an X-Wing public key; optionally sign with the composite signer."""
    import os
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    ss, ct = xwing_encapsulate(recipient_pk)
    sig_id = ALGORITHM_IDS[SIG_COMPOSITE] if signer else 0
    header = _SEALED.pack(SEALED_MAGIC, SEALED_VERSION, ALGORITHM_IDS[KEM_XWING], sig_id,
                          hashlib.sha256(recipient_pk).digest())
    nonce = os.urandom(12)
    body = header + ct + nonce + AESGCM(_sealed_key(ss, header + ct)).encrypt(nonce, plaintext, header + ct)
    if signer:
        pk = signer.public_key()
        body += pk + signer.sign(body, context=b"syswatch/sealed/v1")
    return body


def open_sealed(recipient_sk: bytes, blob: bytes, *, trusted_signer_pk: bytes | None = None) -> bytes:
    """Decrypt; if ``trusted_signer_pk`` is given the blob MUST carry its valid signature."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if len(blob) < _SEALED.size + XWING_CT_BYTES + 12 + 16:
        raise FormatError("sealed blob is truncated")
    magic, version, kem_id, sig_id, rfp = _SEALED.unpack_from(blob)
    if magic != SEALED_MAGIC or version != SEALED_VERSION or kem_id != ALGORITHM_IDS[KEM_XWING]:
        raise FormatError("unsupported sealed format or algorithm")
    if rfp != hashlib.sha256(xwing_public_key(recipient_sk)).digest():
        raise DecryptionError("sealed blob was addressed to a different recipient key")
    if sig_id not in (0, ALGORITHM_IDS[SIG_COMPOSITE]):
        raise FormatError("unsupported signature algorithm")
    sig_len = ED25519_PK_BYTES + MLDSA65_PK_BYTES + ED25519_SIG_BYTES + MLDSA65_SIG_BYTES if sig_id else 0
    if trusted_signer_pk is not None and not sig_id:
        raise SignatureError("a signature was required but the sealed blob is unsigned")
    body = blob[:len(blob) - sig_len] if sig_len else blob
    if sig_id:
        pk = blob[len(body):len(body) + ED25519_PK_BYTES + MLDSA65_PK_BYTES]
        sig = blob[len(body) + len(pk):]
        if trusted_signer_pk is not None and pk != trusted_signer_pk:
            raise SignatureError("sealed blob was signed by an untrusted key")
        composite_verify(pk, sig, body, context=b"syswatch/sealed/v1")
    h_end = _SEALED.size
    header, ct = body[:h_end], body[h_end:h_end + XWING_CT_BYTES]
    nonce, ciphertext = body[h_end + XWING_CT_BYTES:h_end + XWING_CT_BYTES + 12], body[h_end + XWING_CT_BYTES + 12:]
    ss = xwing_decapsulate(recipient_sk, ct)
    try:
        return AESGCM(_sealed_key(ss, header + ct)).decrypt(nonce, ciphertext, header + ct)
    except InvalidTag:
        raise DecryptionError("sealed blob failed authentication") from None


def public_bundle(xwing_pk: bytes, signer_pk: bytes) -> dict:
    """Shareable public-key bundle; verify the fingerprint out of band."""
    return {"format": "syswatch-public-keys", "version": 1,
            "kem": {"algorithm": KEM_XWING, "public_key": xwing_pk.hex(), "sha256": fingerprint(xwing_pk)},
            "signature": {"algorithm": SIG_COMPOSITE, "public_key": signer_pk.hex(), "sha256": fingerprint(signer_pk)}}


def load_public_bundle(text: str) -> tuple[bytes, bytes]:
    try:
        doc = json.loads(text)
        kem, sig = doc["kem"], doc["signature"]
        if doc.get("format") != "syswatch-public-keys" or kem["algorithm"] != KEM_XWING or sig["algorithm"] != SIG_COMPOSITE:
            raise FormatError("unsupported public key bundle")
        kpk, spk = bytes.fromhex(kem["public_key"]), bytes.fromhex(sig["public_key"])
    except FormatError:
        raise
    except (KeyError, TypeError, ValueError):
        raise FormatError("malformed public key bundle") from None
    if fingerprint(kpk) != kem["sha256"] or fingerprint(spk) != sig["sha256"]:
        raise FormatError("public key bundle fingerprint mismatch")
    if len(kpk) != XWING_PK_BYTES or len(spk) != ED25519_PK_BYTES + MLDSA65_PK_BYTES:
        raise FormatError("public key bundle has wrong key sizes")
    return kpk, spk

"""Versioned authenticated-encryption envelope (SWE1).

Binary layout (all integers big-endian)::

    offset  size  field
    0       4     magic        b"SWE1"
    4       1     version      0x01
    5       1     algorithm    0x01 AES-256-GCM | 0x02 ChaCha20-Poly1305
    6       16    key_id       random identifier of the key-ring entry
    22      12    nonce        96-bit, fresh from the OS CSPRNG per message
    34      n+16  ciphertext || 128-bit authentication tag

Associated data = header (bytes 0..33) || b"ctx" || u16(len(context)) || context.

The header is authenticated, so algorithm, key id and version cannot be
swapped without detection. ``context`` is a caller-chosen domain separator
(for example ``b"syswatch/agent-state/v1"``): a ciphertext produced for one
purpose cannot be replayed into another.

Nonces are random. NIST SP 800-38D limits random 96-bit nonces to 2**32
messages per key; ``MAX_MESSAGES_PER_KEY`` in keystore enforces rotation
well below that bound.
"""
from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from typing import Callable

from .errors import CryptoUnavailable, DecryptionError, FormatError

MAGIC = b"SWE1"
VERSION = 1
ALG_AES_256_GCM = 0x01
ALG_CHACHA20_POLY1305 = 0x02
ALGORITHMS = {ALG_AES_256_GCM: "AES-256-GCM", ALG_CHACHA20_POLY1305: "ChaCha20-Poly1305"}
ALGORITHM_IDS = {v: k for k, v in ALGORITHMS.items()}
KEY_BYTES = 32
KEY_ID_BYTES = 16
NONCE_BYTES = 12
TAG_BYTES = 16
_HEADER = struct.Struct("!4sBB16s12s")
HEADER_BYTES = _HEADER.size  # 34
MAX_PLAINTEXT_BYTES = 256 * 1024 * 1024
MAX_CONTEXT_BYTES = 255


@dataclass(frozen=True)
class Header:
    version: int
    algorithm: int
    key_id: bytes
    nonce: bytes

    @property
    def algorithm_name(self) -> str:
        return ALGORITHMS[self.algorithm]

    @property
    def key_id_hex(self) -> str:
        return self.key_id.hex()


def _cipher(algorithm: int, key: bytes):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
    except Exception as exc:
        raise CryptoUnavailable("pyca/cryptography is required for encryption") from exc
    if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_BYTES:
        raise FormatError("encryption keys must be exactly 32 bytes")
    if algorithm == ALG_AES_256_GCM:
        return AESGCM(bytes(key))
    if algorithm == ALG_CHACHA20_POLY1305:
        return ChaCha20Poly1305(bytes(key))
    raise FormatError("unsupported AEAD algorithm identifier")


def _aad(header_bytes: bytes, context: bytes) -> bytes:
    if not isinstance(context, (bytes, bytearray)) or not context or len(context) > MAX_CONTEXT_BYTES:
        raise FormatError("context must be 1..255 bytes")
    return header_bytes + b"ctx" + len(context).to_bytes(2, "big") + bytes(context)


def encrypt(key: bytes, key_id: bytes, plaintext: bytes, *, context: bytes,
            algorithm: int = ALG_AES_256_GCM, nonce: bytes | None = None) -> bytes:
    """Encrypt ``plaintext``. ``nonce`` is for known-answer tests only."""
    if not isinstance(plaintext, (bytes, bytearray, memoryview)):
        raise TypeError("plaintext must be bytes")
    if len(plaintext) > MAX_PLAINTEXT_BYTES:
        raise FormatError("plaintext exceeds the 256 MiB envelope limit")
    if not isinstance(key_id, (bytes, bytearray)) or len(key_id) != KEY_ID_BYTES:
        raise FormatError("key_id must be 16 bytes")
    if nonce is None:
        nonce = os.urandom(NONCE_BYTES)
    elif len(nonce) != NONCE_BYTES:
        raise FormatError("nonce must be 12 bytes")
    cipher = _cipher(algorithm, key)
    header = _HEADER.pack(MAGIC, VERSION, algorithm, bytes(key_id), bytes(nonce))
    return header + cipher.encrypt(bytes(nonce), bytes(plaintext), _aad(header, context))


def parse_header(blob: bytes) -> Header:
    if not isinstance(blob, (bytes, bytearray)) or len(blob) < HEADER_BYTES + TAG_BYTES:
        raise FormatError("ciphertext is truncated")
    magic, version, algorithm, key_id, nonce = _HEADER.unpack_from(blob)
    if magic != MAGIC:
        raise FormatError("not a SYSWATCH encrypted envelope")
    if version != VERSION:
        raise FormatError(f"unsupported envelope version {version}")
    if algorithm not in ALGORITHMS:
        raise FormatError("unsupported AEAD algorithm identifier")
    return Header(version, algorithm, key_id, nonce)


def decrypt(key_lookup: Callable[[bytes], bytes], blob: bytes, *, context: bytes) -> bytes:
    """Authenticate and decrypt. Raises DecryptionError; never returns partial plaintext."""
    header = parse_header(blob)
    key = key_lookup(header.key_id)
    cipher = _cipher(header.algorithm, key)
    try:
        from cryptography.exceptions import InvalidTag
    except Exception as exc:  # pragma: no cover
        raise CryptoUnavailable("pyca/cryptography is required for decryption") from exc
    try:
        return cipher.decrypt(header.nonce, bytes(blob[HEADER_BYTES:]), _aad(bytes(blob[:HEADER_BYTES]), context))
    except InvalidTag:
        raise DecryptionError("authentication failed: wrong key, wrong context, or tampered data") from None

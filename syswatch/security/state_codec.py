"""Encryption codec for SYSWATCH state files (opt-in, fail-closed).

Enable with ``SYSWATCH_STATE_ENCRYPTION=aes-256-gcm`` (or ``chacha20-poly1305``).
Keys come from the key ring (SYSWATCH_KEY_DIR / SYSWATCH_KEY_BACKEND). The key
directory must not be the state directory or inside it, so a copy of the
state directory never carries the key that decrypts it.
"""
from __future__ import annotations

import os
from pathlib import Path

from .errors import KeyStoreError
from .keystore import KeyRing

_MODES = {"1": "AES-256-GCM", "on": "AES-256-GCM", "true": "AES-256-GCM", "aes-256-gcm": "AES-256-GCM",
          "chacha20-poly1305": "ChaCha20-Poly1305"}


def _inside(child: Path, parent: Path) -> bool:
    child, parent = child.resolve(), parent.resolve()
    return child == parent or parent in child.parents


class StateCodec:
    def __init__(self, ring: KeyRing, *, context: bytes, algorithm: str = "AES-256-GCM"):
        self.ring, self.context, self.algorithm = ring, context, algorithm

    def encode(self, plaintext: bytes) -> bytes:
        return self.ring.encrypt(plaintext, context=self.context, algorithm=self.algorithm)

    def decode(self, blob: bytes) -> bytes:
        return self.ring.decrypt(blob, context=self.context)


def codec_from_environment(*, context: bytes) -> StateCodec:
    mode = os.environ.get("SYSWATCH_STATE_ENCRYPTION", "").strip().lower()
    if mode not in _MODES:
        raise KeyStoreError(f"unsupported SYSWATCH_STATE_ENCRYPTION value: {mode!r}")
    ring = KeyRing()
    state_dir = os.environ.get("SYSWATCH_STATE_DIR")
    if state_dir and _inside(ring.directory, Path(state_dir)):
        raise KeyStoreError("refusing to use a key directory inside the encrypted state directory")
    ring.active_id("aead")  # fail closed now if no key exists
    return StateCodec(ring, context=context, algorithm=_MODES[mode])

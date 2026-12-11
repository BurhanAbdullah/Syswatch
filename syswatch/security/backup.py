"""Password-wrapped key ring backup (format ``syswatch-key-backup`` v1).

KEK = scrypt(password, salt=16 random bytes, n=2**17, r=8, p=1, len=32)
     (RFC 7914; ~128 MiB memory per attempt; parameters are stored in the
     file so they can be raised later without breaking old backups).
Body = AES-256-GCM(KEK, nonce=12 random bytes, plaintext=key material JSON,
     aad=canonical JSON of every header field).

The backup contains every non-destroyed key, including retired keys, so
historical evidence remains decryptable after restore. Store it offline,
separately from the encrypted data and from the password.
"""
from __future__ import annotations

import base64
import json
import os
import time

from .errors import CryptoUnavailable, DecryptionError, FormatError
from .keystore import KINDS, KeyRing

FORMAT_NAME = "syswatch-key-backup"
VERSION = 1
MIN_PASSWORD_CHARS = 12
SCRYPT_DEFAULT = {"n": 2 ** 17, "r": 8, "p": 1}
SCRYPT_MIN_N = 2 ** 14


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def _kek(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    try:
        from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    except Exception as exc:
        raise CryptoUnavailable("pyca/cryptography is required for backups") from exc
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(password.encode("utf-8"))


def _aad(header: dict) -> bytes:
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode()


def export_backup(ring: KeyRing, password: str, *, scrypt_params: dict | None = None) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if len(password) < MIN_PASSWORD_CHARS:
        raise FormatError(f"backup password must have at least {MIN_PASSWORD_CHARS} characters")
    params = dict(scrypt_params or SCRYPT_DEFAULT)
    entries = []
    for info in ring.list():
        if info.destroyed:
            continue
        material = ring.backend.load(info.kid, KINDS[info.kind])
        entries.append({"kid": info.kid, "kind": info.kind, "algorithm": info.algorithm, "status": info.status,
                        "created": info.created, "material": _b64(material)})
    salt, nonce = os.urandom(16), os.urandom(12)
    header = {"format": FORMAT_NAME, "version": VERSION, "created": int(time.time()),
              "kdf": {"name": "scrypt", **params, "salt": _b64(salt)}, "aead": "AES-256-GCM", "nonce": _b64(nonce)}
    plaintext = json.dumps({"keys": entries}).encode()
    ciphertext = AESGCM(_kek(password, salt, **params)).encrypt(nonce, plaintext, _aad(header))
    return json.dumps({**header, "ciphertext": _b64(ciphertext)}, indent=2).encode()


def read_backup(blob: bytes, password: str) -> list[dict]:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    try:
        doc = json.loads(blob.decode("utf-8"))
        header = {k: doc[k] for k in ("format", "version", "created", "kdf", "aead", "nonce")}
        kdf = header["kdf"]
        if header["format"] != FORMAT_NAME or header["version"] != VERSION or header["aead"] != "AES-256-GCM":
            raise FormatError("unsupported backup format")
        if kdf.get("name") != "scrypt" or int(kdf["n"]) < SCRYPT_MIN_N or int(kdf["r"]) < 8 or int(kdf["p"]) < 1:
            raise FormatError("backup KDF parameters are below the accepted minimum")
        salt, nonce, ciphertext = _unb64(kdf["salt"]), _unb64(header["nonce"]), _unb64(doc["ciphertext"])
    except FormatError:
        raise
    except (KeyError, TypeError, ValueError, UnicodeDecodeError):
        raise FormatError("backup file is malformed") from None
    kek = _kek(password, salt, int(kdf["n"]), int(kdf["r"]), int(kdf["p"]))
    try:
        plaintext = AESGCM(kek).decrypt(nonce, ciphertext, _aad(header))
    except InvalidTag:
        raise DecryptionError("backup authentication failed: wrong password or tampered file") from None
    keys = json.loads(plaintext)["keys"]
    for entry in keys:
        if entry["kind"] not in KINDS or len(_unb64(entry["material"])) != KINDS[entry["kind"]]:
            raise FormatError("backup contains an invalid key entry")
    return keys


def restore_backup(ring: KeyRing, blob: bytes, password: str) -> dict:
    restored = skipped = 0
    for entry in read_backup(blob, password):
        added = ring.import_key(entry["kid"], entry["kind"], entry["algorithm"], entry["status"], entry["created"],
                                _unb64(entry["material"]), make_active=True)
        restored, skipped = restored + added, skipped + (not added)
    return {"restored": restored, "already_present": skipped}

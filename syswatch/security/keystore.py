"""Key ring with OS-backed protection of key material.

The key ring keeps *metadata* (identifiers, algorithm, status, timestamps)
in ``keyring.json`` and delegates *material* to a backend:

* ``file``     – raw key files (Linux default). Owner-only (0600) or
                 root:syswatch 0640 in a root-owned 0750 directory so the
                 unprivileged service can read but never replace keys.
* ``dpapi``    – Windows Data Protection API (CryptProtectData). Machine
                 scope by default, combined with a directory ACL limited to
                 Administrators, SYSTEM and the service account.
* ``keychain`` – macOS Keychain Services generic-password items, written
                 through ``/usr/bin/security`` in interactive mode so secrets
                 never appear in a process argument list.

Status model: ``active`` (encrypt + decrypt) -> ``retired`` (decrypt only,
after rotation) -> ``revoked`` (no use; material optionally destroyed).
Historical evidence stays readable after rotation because retired keys are
kept.

Keys are generated from the OS CSPRNG. They are never derived from
usernames, hostnames, serial numbers or passwords.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from . import aead
from ._fs import (IS_WINDOWS, atomic_write, check_private_file, create_exclusive, ensure_private_dir,
                  exclusive_lock, read_regular_file)
from .errors import KeyNotFound, KeyRevoked, KeyStoreError

FORMAT = 1
METADATA_NAME = "keyring.json"
MAX_METADATA_BYTES = 1024 * 1024
KINDS = {"aead": 32, "xwing": 32, "mldsa65": 32, "ed25519": 32}
STATUSES = ("active", "retired", "revoked")
DEFAULT_ROTATION_DAYS = 90


# ---------------------------------------------------------------- backends

class FileBackend:
    name = "file"

    def __init__(self, directory: Path, file_mode: int = 0o600):
        self.directory = Path(directory) / "material"
        self.file_mode = file_mode

    def _path(self, kid: str) -> Path:
        if len(kid) != 32 or any(c not in "0123456789abcdef" for c in kid):
            raise KeyStoreError("invalid key identifier")
        return self.directory / f"{kid}.key"

    def store(self, kid: str, material: bytes) -> None:
        # Group-readable mode (root writes, service group reads) needs a traversable directory.
        ensure_private_dir(self.directory, 0o750 if self.file_mode & 0o040 else 0o700)
        create_exclusive(self._path(kid), material, self.file_mode)

    def load(self, kid: str, size: int) -> bytes:
        path = self._path(kid)
        try:
            data = read_regular_file(path, size)
        except FileNotFoundError:
            raise KeyNotFound(f"key material missing for {kid}") from None
        check_private_file(path)
        if len(data) != size:
            raise KeyStoreError(f"key material for {kid} has the wrong length")
        return data

    def delete(self, kid: str) -> None:
        path = self._path(kid)
        try:
            size = path.stat().st_size
            with open(path, "r+b") as handle:  # best-effort overwrite before unlink
                handle.write(b"\0" * size)
                handle.flush()
                os.fsync(handle.fileno())
            path.unlink()
        except FileNotFoundError:
            pass


class DPAPIBackend:
    """Windows DPAPI. Blobs are useless off this machine (machine scope) or
    outside this account (user scope)."""
    name = "dpapi"
    _ENTROPY = b"SYSWATCH/keystore/dpapi/v1"

    def __init__(self, directory: Path, scope: str = "machine"):
        if not IS_WINDOWS:
            raise KeyStoreError("DPAPI is only available on Windows")
        if scope not in ("machine", "user"):
            raise KeyStoreError("DPAPI scope must be 'machine' or 'user'")
        self.directory = Path(directory) / "material"
        self.scope = scope

    @staticmethod
    def _blob_type():
        import ctypes
        from ctypes import wintypes

        class DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]
        return DATA_BLOB

    def _call(self, protect: bool, data: bytes) -> bytes:
        import ctypes
        DATA_BLOB = self._blob_type()
        crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        buf_in = ctypes.create_string_buffer(data, len(data))
        buf_ent = ctypes.create_string_buffer(self._ENTROPY, len(self._ENTROPY))
        blob_in = DATA_BLOB(len(data), ctypes.cast(buf_in, ctypes.POINTER(ctypes.c_char)))
        entropy = DATA_BLOB(len(self._ENTROPY), ctypes.cast(buf_ent, ctypes.POINTER(ctypes.c_char)))
        blob_out = DATA_BLOB()
        flags = 0x1 | (0x4 if self.scope == "machine" else 0)  # UI_FORBIDDEN | LOCAL_MACHINE
        if protect:
            ok = crypt32.CryptProtectData(ctypes.byref(blob_in), "SYSWATCH key", ctypes.byref(entropy), None, None,
                                          flags, ctypes.byref(blob_out))
        else:
            ok = crypt32.CryptUnprotectData(ctypes.byref(blob_in), None, ctypes.byref(entropy), None, None,
                                            0x1, ctypes.byref(blob_out))
        if not ok:
            raise KeyStoreError(f"DPAPI {'protect' if protect else 'unprotect'} failed (error {ctypes.get_last_error()})")
        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            kernel32.LocalFree(blob_out.pbData)

    def _path(self, kid: str) -> Path:
        if len(kid) != 32 or any(c not in "0123456789abcdef" for c in kid):
            raise KeyStoreError("invalid key identifier")
        return self.directory / f"{kid}.dpapi"

    def store(self, kid: str, material: bytes) -> None:
        ensure_private_dir(self.directory)
        create_exclusive(self._path(kid), self._call(True, material))

    def load(self, kid: str, size: int) -> bytes:
        try:
            blob = read_regular_file(self._path(kid), 64 * 1024)
        except FileNotFoundError:
            raise KeyNotFound(f"key material missing for {kid}") from None
        data = self._call(False, blob)
        if len(data) != size:
            raise KeyStoreError(f"key material for {kid} has the wrong length")
        return data

    def delete(self, kid: str) -> None:
        try:
            self._path(kid).unlink()
        except FileNotFoundError:
            pass


class KeychainBackend:
    """macOS Keychain Services via /usr/bin/security (stdin, never argv)."""
    name = "keychain"
    SERVICE = "com.syswatch.keystore"
    TOOL = "/usr/bin/security"

    def __init__(self, keychain: str | None = None):
        if sys.platform != "darwin":
            raise KeyStoreError("Keychain Services are only available on macOS")
        self.keychain = keychain or os.environ.get("SYSWATCH_KEYCHAIN") or None

    def _target(self) -> list[str]:
        return [self.keychain] if self.keychain else []

    @staticmethod
    def _check_token(value: str) -> str:
        if not value or any(c not in "0123456789abcdef" for c in value):
            raise KeyStoreError("invalid keychain token")
        return value

    def store(self, kid: str, material: bytes) -> None:
        kid = self._check_token(kid)
        secret = self._check_token(material.hex())
        target = f' "{self.keychain}"' if self.keychain else ""
        if self.keychain and any(c in self.keychain for c in '"\n\\'):
            raise KeyStoreError("unsupported keychain path")
        command = f'add-generic-password -s {self.SERVICE} -a {kid} -l "SYSWATCH key {kid}" -w {secret}{target}\n'
        proc = subprocess.run([self.TOOL, "-i"], input=command, text=True, capture_output=True, timeout=30)
        if proc.returncode != 0 or "error" in proc.stderr.lower():
            raise KeyStoreError("Keychain rejected the key item (is the keychain unlocked?)")
        if self.load(kid, len(material)) != material:
            raise KeyStoreError("Keychain round-trip verification failed")

    def load(self, kid: str, size: int) -> bytes:
        kid = self._check_token(kid)
        proc = subprocess.run([self.TOOL, "find-generic-password", "-s", self.SERVICE, "-a", kid, "-w", *self._target()],
                              capture_output=True, text=True, timeout=30)
        if proc.returncode != 0:
            raise KeyNotFound(f"key material missing from keychain for {kid}")
        try:
            data = bytes.fromhex(proc.stdout.strip())
        except ValueError:
            raise KeyStoreError("keychain item is malformed") from None
        if len(data) != size:
            raise KeyStoreError(f"key material for {kid} has the wrong length")
        return data

    def delete(self, kid: str) -> None:
        kid = self._check_token(kid)
        subprocess.run([self.TOOL, "delete-generic-password", "-s", self.SERVICE, "-a", kid, *self._target()],
                       capture_output=True, text=True, timeout=30)


def default_key_dir() -> Path:
    env = os.environ.get("SYSWATCH_KEY_DIR")
    if env:
        return Path(env)
    if IS_WINDOWS:
        return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "SYSWATCH" / "keys"
    if sys.platform == "darwin":
        if os.geteuid() == 0:
            return Path("/Library/Application Support/SYSWATCH/keys")
        return Path.home() / "Library" / "Application Support" / "SYSWATCH" / "keys"
    if Path("/etc/syswatch/keys").is_dir() or os.geteuid() == 0:
        return Path("/etc/syswatch/keys")
    return Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "syswatch" / "keys"


def make_backend(name: str | None, directory: Path):
    name = (name or os.environ.get("SYSWATCH_KEY_BACKEND") or "").strip().lower()
    if not name:
        name = "dpapi" if IS_WINDOWS else "keychain" if sys.platform == "darwin" else "file"
    if name == "file":
        mode = 0o640 if os.environ.get("SYSWATCH_KEY_GROUP_READABLE") == "1" else 0o600
        return FileBackend(directory, mode)
    if name == "dpapi":
        return DPAPIBackend(directory, os.environ.get("SYSWATCH_DPAPI_SCOPE", "machine"))
    if name == "keychain":
        return KeychainBackend()
    raise KeyStoreError(f"unknown key backend: {name}")


# ---------------------------------------------------------------- key ring

@dataclass(frozen=True)
class KeyInfo:
    kid: str
    kind: str
    algorithm: str
    status: str
    created: float
    retired: float | None = None
    revoked: float | None = None
    destroyed: bool = False

    def as_dict(self) -> dict:
        return dict(self.__dict__)


def _checksum(doc: dict) -> str:
    body = {k: doc[k] for k in ("format", "backend", "active", "keys")}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class KeyRing:
    def __init__(self, directory: Path | str | None = None, backend=None):
        self.directory = Path(directory) if directory else default_key_dir()
        self.backend = backend if backend is not None else make_backend(None, self.directory)
        self.metadata_path = self.directory / METADATA_NAME
        self.lock_path = self.directory / ".keyring.lock"

    # ---- metadata
    def _empty(self) -> dict:
        return {"format": FORMAT, "backend": self.backend.name, "active": {}, "keys": {}}

    def _read(self) -> dict:
        try:
            raw = read_regular_file(self.metadata_path, MAX_METADATA_BYTES)
        except FileNotFoundError:
            return self._empty()
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise KeyStoreError("key ring metadata is corrupt (unparseable); restore from backup") from None
        if not isinstance(doc, dict) or doc.get("format") != FORMAT:
            raise KeyStoreError("key ring metadata has an unsupported format")
        if doc.get("checksum") != _checksum(doc):
            raise KeyStoreError("key ring metadata failed its integrity checksum; restore from backup")
        if doc.get("backend") != self.backend.name:
            raise KeyStoreError(f"key ring was created with backend {doc.get('backend')!r}, not {self.backend.name!r}")
        for kid, info in doc["keys"].items():
            if info.get("kind") not in KINDS or info.get("status") not in STATUSES:
                raise KeyStoreError(f"key ring entry {kid} is invalid")
        return doc

    def _write(self, doc: dict) -> None:
        doc["checksum"] = _checksum(doc)
        atomic_write(self.metadata_path, json.dumps(doc, indent=2, sort_keys=True).encode(), 0o640)

    def _mutate(self):
        group = isinstance(self.backend, FileBackend) and bool(self.backend.file_mode & 0o040)
        ensure_private_dir(self.directory, 0o750 if group else 0o700)
        return exclusive_lock(self.lock_path)

    # ---- queries
    def exists(self) -> bool:
        return self.metadata_path.exists()

    def list(self) -> list[KeyInfo]:
        doc = self._read()
        return [KeyInfo(kid=k, **v) for k, v in sorted(doc["keys"].items(), key=lambda kv: kv[1]["created"])]

    def info(self, kid: str) -> KeyInfo:
        doc = self._read()
        if kid not in doc["keys"]:
            raise KeyNotFound(f"unknown key id {kid}")
        return KeyInfo(kid=kid, **doc["keys"][kid])

    def active_id(self, kind: str = "aead") -> str:
        kid = self._read()["active"].get(kind)
        if not kid:
            raise KeyNotFound(f"no active {kind} key; run 'syswatch crypto keys create'")
        return kid

    def material(self, kid: str) -> bytes:
        info = self.info(kid)
        if info.status == "revoked":
            raise KeyRevoked(f"key {kid} is revoked")
        return self.backend.load(kid, KINDS[info.kind])

    def active(self, kind: str = "aead") -> tuple[str, bytes]:
        kid = self.active_id(kind)
        return kid, self.material(kid)

    # ---- mutations
    def create(self, kind: str = "aead", *, algorithm: str | None = None, activate: bool | None = None,
               material: bytes | None = None) -> str:
        if kind not in KINDS:
            raise KeyStoreError(f"unknown key kind {kind}")
        algorithm = algorithm or {"aead": "AES-256-GCM", "xwing": "X-Wing", "mldsa65": "ML-DSA-65",
                                  "ed25519": "Ed25519"}[kind]
        with self._mutate():
            doc = self._read()
            kid = secrets.token_hex(aead.KEY_ID_BYTES)
            data = material if material is not None else secrets.token_bytes(KINDS[kind])
            if len(data) != KINDS[kind]:
                raise KeyStoreError("key material has the wrong length")
            self.backend.store(kid, data)
            if activate is None:
                activate = kind not in doc["active"]
            if activate and doc["active"].get(kind):
                old = doc["keys"][doc["active"][kind]]
                old["status"], old["retired"] = "retired", time.time()
            doc["keys"][kid] = {"kind": kind, "algorithm": algorithm, "status": "active" if activate else "retired",
                                "created": time.time(), "retired": None if activate else time.time(),
                                "revoked": None, "destroyed": False}
            if activate:
                doc["active"][kind] = kid
            self._write(doc)
            return kid

    def rotate(self, kind: str = "aead") -> str:
        """Create and activate a new key; the previous one stays decrypt-only."""
        return self.create(kind, activate=True)

    def revoke(self, kid: str, *, destroy: bool = False) -> None:
        with self._mutate():
            doc = self._read()
            if kid not in doc["keys"]:
                raise KeyNotFound(f"unknown key id {kid}")
            entry = doc["keys"][kid]
            entry["status"], entry["revoked"] = "revoked", time.time()
            for kind, active in list(doc["active"].items()):
                if active == kid:
                    del doc["active"][kind]
            if destroy:
                self.backend.delete(kid)
                entry["destroyed"] = True
            self._write(doc)

    def import_key(self, kid: str, kind: str, algorithm: str, status: str, created: float, material: bytes,
                   *, make_active: bool) -> bool:
        """Used by backup restore. Returns False if the identical key already exists."""
        with self._mutate():
            doc = self._read()
            if kid in doc["keys"]:
                if self.backend.load(kid, KINDS[kind]) != material:
                    raise KeyStoreError(f"key id collision with different material: {kid}")
                return False
            self.backend.store(kid, material)
            if status == "revoked":
                new_status = "revoked"
            elif make_active and status == "active" and kind not in doc["active"]:
                new_status = "active"
                doc["active"][kind] = kid
            else:
                new_status = "retired"
            doc["keys"][kid] = {"kind": kind, "algorithm": algorithm, "status": new_status, "created": created,
                                "retired": None, "revoked": None, "destroyed": False}
            self._write(doc)
            return True

    # ---- convenience
    def encrypt(self, plaintext: bytes, *, context: bytes, algorithm: str = "AES-256-GCM") -> bytes:
        kid, key = self.active("aead")
        return aead.encrypt(key, bytes.fromhex(kid), plaintext, context=context,
                            algorithm=aead.ALGORITHM_IDS[algorithm])

    def decrypt(self, blob: bytes, *, context: bytes) -> bytes:
        def lookup(key_id: bytes) -> bytes:
            info = self.info(key_id.hex())
            if info.kind != "aead":
                raise KeyStoreError("envelope references a non-encryption key")
            return self.material(key_id.hex())
        return aead.decrypt(lookup, blob, context=context)

    def rotation_due(self, days: int = DEFAULT_ROTATION_DAYS) -> bool:
        try:
            info = self.info(self.active_id("aead"))
        except KeyNotFound:
            return True
        return time.time() - info.created > days * 86400

    def selftest(self) -> dict:
        """Encrypt/decrypt health check with the active key; never prints material."""
        from .errors import DecryptionError
        probe = secrets.token_bytes(64)
        blob = self.encrypt(probe, context=b"syswatch/selftest/v1")
        ok_roundtrip = self.decrypt(blob, context=b"syswatch/selftest/v1") == probe
        tampered = bytearray(blob)
        tampered[-1] ^= 1
        try:
            self.decrypt(bytes(tampered), context=b"syswatch/selftest/v1")
            ok_tamper = False
        except DecryptionError:
            ok_tamper = True
        try:
            self.decrypt(blob, context=b"syswatch/other/v1")
            ok_context = False
        except DecryptionError:
            ok_context = True
        return {"backend": self.backend.name, "active_key": self.active_id("aead"), "roundtrip": ok_roundtrip,
                "tamper_rejected": ok_tamper, "context_bound": ok_context,
                "ok": ok_roundtrip and ok_tamper and ok_context}


def iter_public(infos: Iterable[KeyInfo]) -> list[dict]:
    return [i.as_dict() for i in infos]

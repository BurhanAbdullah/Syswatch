#!/usr/bin/env python3
"""Fail-closed local persistence for protected SYSWATCH state."""

from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import tempfile
from typing import Any

from protected_state import MAX_PAYLOAD_BYTES, ProtectedState, seal_state, verify_state

KEY_BYTES = 32
MAX_STATE_FILE_BYTES = MAX_PAYLOAD_BYTES + 512


class ProtectedStateStore:
    """Persist one bounded integrity-protected state object locally."""

    def __init__(self, directory: Path, *, key_name: str = "state.key", state_name: str = "state.json",
                 key_directory: Path | None = None) -> None:
        """``key_directory`` keeps the HMAC key outside the state directory (audit SW-2026-007), so a
        copy of the state directory does not carry the key that authenticates it. The default keeps the
        original co-located layout for compatibility."""
        self.directory = Path(directory)
        self.key_directory = Path(key_directory) if key_directory is not None else self.directory
        if self.key_directory.resolve() != self.directory.resolve() and \
                self.directory.resolve() in self.key_directory.resolve().parents:
            raise ValueError("protected state key directory must not be inside the state directory")
        self.key_path = self.key_directory / key_name
        self.state_path = self.directory / state_name

    def _ensure_directory(self) -> None:
        if self.directory.exists() and self.directory.is_symlink():
            raise ValueError("protected state directory must not be a symlink")
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.directory.is_symlink():
            raise ValueError("protected state directory must not be a symlink")
        os.chmod(self.directory, 0o700)

    def _read_existing_key(self) -> bytes:
        fd = os.open(self.key_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            key = os.read(fd, KEY_BYTES + 1)
        finally:
            os.close(fd)
        if len(key) != KEY_BYTES:
            raise ValueError("protected state key has invalid length")
        return key

    def _ensure_key_directory(self) -> None:
        if self.key_directory == self.directory:
            return self._ensure_directory()
        if self.key_directory.is_symlink():
            raise ValueError("protected state key directory must not be a symlink")
        self.key_directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.key_directory, 0o700)

    def _load_or_create_key(self) -> bytes:
        self._ensure_directory()
        self._ensure_key_directory()
        try:
            return self._read_existing_key()
        except FileNotFoundError:
            key = secrets.token_bytes(KEY_BYTES)
            fd, temp_name = tempfile.mkstemp(prefix=".key-", dir=self.key_directory, text=False)
            temp_path = Path(temp_name)
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(key)
                    stream.flush()
                    os.fsync(stream.fileno())
                try:
                    # Publish only after the complete key is durable. Hard-link
                    # creation is non-replacing, so concurrent initializers can
                    # never overwrite the winner's key.
                    os.link(temp_path, self.key_path, follow_symlinks=False)
                except FileExistsError:
                    return self._read_existing_key()
                return key
            finally:
                try:
                    temp_path.unlink()
                except FileNotFoundError:
                    pass

    def _read_key_without_creation(self) -> bytes:
        if not self.directory.exists() or self.directory.is_symlink():
            raise ValueError("protected state directory is unavailable")
        if self.key_path.is_symlink():
            raise ValueError("protected state key must not be a symlink")
        return self._read_existing_key()

    def save(self, payload: dict[str, Any]) -> ProtectedState:
        """Seal and atomically persist state; fail closed on filesystem errors."""
        key = self._load_or_create_key()
        state = seal_state(payload, key=key)
        encoded = json.dumps(state.as_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        if len(encoded) > MAX_STATE_FILE_BYTES:
            raise ValueError("protected state file exceeds bounded size")
        self._ensure_directory()
        fd, temp_name = tempfile.mkstemp(prefix=".state-", dir=self.directory, text=False)
        temp_path = Path(temp_name)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp_path, self.state_path)
            os.chmod(self.state_path, 0o600)
        except Exception:
            try:
                temp_path.unlink()
            except FileNotFoundError:
                pass
            raise
        return state

    def load(self) -> dict[str, Any] | None:
        """Load, bound, decode, and verify state; return None when absent."""
        if not self.state_path.exists():
            return None
        if self.state_path.is_symlink():
            raise ValueError("protected state path must not be a symlink")
        stat_result = self.state_path.stat()
        if stat_result.st_size > MAX_STATE_FILE_BYTES:
            raise ValueError("protected state file exceeds bounded size")
        key = self._load_or_create_key()
        raw = self.state_path.read_bytes()
        candidate = json.loads(raw.decode("utf-8"))
        return verify_state(candidate, key=key)

    def check(self) -> dict[str, Any]:
        """Return read-only integrity health without creating or changing state."""
        if not self.directory.exists():
            return {"state": "ABSENT", "integrity": "NOT_CHECKED", "recoverable": True}
        if self.directory.is_symlink():
            return {"state": "INVALID", "integrity": "FAIL", "recoverable": False}
        if not self.key_path.exists() or not self.state_path.exists():
            return {"state": "INCOMPLETE", "integrity": "FAIL", "recoverable": False}
        try:
            key = self._read_key_without_creation()
            if self.state_path.is_symlink():
                raise ValueError("protected state path must not be a symlink")
            if self.state_path.stat().st_size > MAX_STATE_FILE_BYTES:
                raise ValueError("protected state file exceeds bounded size")
            candidate = json.loads(self.state_path.read_bytes().decode("utf-8"))
            verify_state(candidate, key=key)
            return {"state": "PRESENT", "integrity": "PASS", "recoverable": True}
        except (OSError, ValueError, TypeError, UnicodeError, json.JSONDecodeError):
            return {"state": "CORRUPT", "integrity": "FAIL", "recoverable": False}

"""Small filesystem helpers: exclusive locks, atomic writes, safe reads."""
from __future__ import annotations

import os
import stat
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from .errors import KeyStoreError

IS_WINDOWS = sys.platform.startswith("win")


@contextmanager
def exclusive_lock(path: Path):
    fd = os.open(str(path), os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        if IS_WINDOWS:
            import msvcrt
            for _ in range(500):
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    time.sleep(0.01)
            else:
                raise KeyStoreError("timed out waiting for key ring lock")
            try:
                yield
            finally:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def atomic_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    fd, tmp = tempfile.mkstemp(prefix="." + path.name + "-", dir=str(path.parent))
    try:
        if not IS_WINDOWS:
            os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def create_exclusive(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Durably create ``path``; never replace an existing file."""
    fd, tmp = tempfile.mkstemp(prefix="." + path.name + "-", dir=str(path.parent))
    try:
        if not IS_WINDOWS:
            os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if IS_WINDOWS:
            if path.exists():
                raise FileExistsError(str(path))
            os.rename(tmp, path)  # fails if the destination exists
            tmp = None
        else:
            os.link(tmp, path)  # non-replacing publish
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass


def read_regular_file(path: Path, max_bytes: int) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    if IS_WINDOWS and path.is_symlink():
        raise KeyStoreError(f"refusing symlinked key file: {path.name}")
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if isinstance(exc, FileNotFoundError):
            raise
        raise KeyStoreError(f"cannot open {path.name}: {exc.strerror}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise KeyStoreError(f"{path.name} is not a regular file")
        data = os.read(fd, max_bytes + 1)
    finally:
        os.close(fd)
    if len(data) > max_bytes:
        raise KeyStoreError(f"{path.name} exceeds its size bound")
    return data


def ensure_private_dir(path: Path, mode: int = 0o700) -> None:
    if path.is_symlink():
        raise KeyStoreError(f"key directory must not be a symlink: {path}")
    if not path.exists():
        if IS_WINDOWS:
            # Python >= 3.12.4 (CVE-2024-4030) turns mkdir(mode=0o700) into an owner-only ACL on
            # Windows, which would lock the service SID out of keys created by an Administrator.
            # Inherit the installer-managed ACL of %ProgramData%\SYSWATCH instead.
            path.mkdir(parents=True, exist_ok=True)
        else:
            path.mkdir(mode=mode, parents=True, exist_ok=True)
        if not IS_WINDOWS:
            # mkdir's mode is filtered by the umask. Keep a setgid bit inherited
            # from a root:syswatch 2750 parent so group-readable keys stay readable
            # by the service group.
            inherited = path.parent.stat().st_mode & stat.S_ISGID
            os.chmod(path, mode | inherited)
    if path.is_symlink() or not path.is_dir():
        raise KeyStoreError(f"key directory is not a directory: {path}")
    if not IS_WINDOWS:
        st = path.stat()
        if st.st_mode & 0o022:
            raise KeyStoreError(f"key directory is group/world writable: {path}")
        if st.st_uid not in (os.geteuid(), 0):
            raise KeyStoreError(f"key directory is owned by another user: {path}")


def check_private_file(path: Path) -> None:
    if IS_WINDOWS:
        return
    st = os.lstat(path)
    if st.st_mode & 0o037:
        raise KeyStoreError(f"key file {path.name} is accessible to other users (mode {oct(st.st_mode & 0o777)})")

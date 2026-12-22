"""Temporary-file cleanup — cross-platform, preview-first, confirmation-gated.

This reclaims **disk** space by removing stale files from the operating
system's own temporary directories. It is deliberately conservative:

* It is honest about what it does. Deleting temp files frees *disk* space,
  not RAM. SYSWATCH does not kill processes or purge memory to "free RAM" —
  that is unsafe on a live host and is not what a monitor should do.
* It is the only *destructive* action in SYSWATCH, so it is two-step:
  ``scan()`` is read-only and only reports what could be reclaimed; ``clean()``
  refuses to do anything unless it is called with ``confirm=True`` (the
  dashboard only sends that after the user confirms in a dialog).
* It only ever touches well-known OS temp roots (``%TEMP%`` / ``C:\\Windows\\
  Temp`` on Windows; ``$TMPDIR`` / ``/tmp`` / ``/var/tmp`` on macOS and Linux
  — the same roots are used for servers). It never deletes system files,
  user documents, or anything outside those roots.
* Every candidate path is re-resolved and verified to still live *inside* a
  temp root before it is unlinked, so a symlink or ``..`` cannot be used to
  escape the root and delete something elsewhere.
* Symlinks are never followed and never deleted (the target could be
  anything), directories are left in place (only now-empty ones are tidied),
  and files modified within the age guard (default 1 hour) are skipped because
  they are likely still in use.
* Per-file errors (a file locked/in-use on Windows, a permission denial) are
  caught and reported, never fatal.
"""
from __future__ import annotations

import os
import sys
import time
import tempfile
from pathlib import Path

# Files modified more recently than this are skipped — they are likely still
# in use by a running program, and removing them can break it.
DEFAULT_MIN_AGE_SECONDS = 3600  # 1 hour

# Bounds so a scan or clean can never stall the agent on a huge temp tree.
_MAX_FILES = 500_000
_DEADLINE_SECONDS = 25.0
_MAX_SAMPLE = 40            # sample paths returned to the UI (preview only)
_MAX_FAILED = 50           # failed-deletion details returned


def _temp_roots():
    """Resolved, de-duplicated OS temp roots that exist, worst-case per OS."""
    raw = []
    system = sys.platform
    if system.startswith("win"):
        for var in ("TEMP", "TMP"):
            v = os.environ.get(var)
            if v:
                raw.append(("User temp (%%%s%%)" % var, v))
        windir = os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows"
        raw.append(("Windows temp", os.path.join(windir, "Temp")))
    else:
        tmpdir = tempfile.gettempdir()  # honours TMPDIR (macOS per-user /var/folders/.../T)
        raw.append(("System temp", tmpdir))
        # These standard temp directories are the targets we clean, not paths we
        # write to insecurely, so bandit's hardcoded-/tmp warning does not apply.
        if system == "darwin":
            raw.append(("/tmp", "/tmp"))          # nosec B108
            raw.append(("/var/tmp", "/var/tmp"))  # nosec B108
        else:  # linux + servers
            raw.append(("/tmp", "/tmp"))          # nosec B108
            raw.append(("/var/tmp", "/var/tmp"))  # nosec B108

    roots, seen = [], set()
    for label, path in raw:
        try:
            resolved = Path(path).resolve(strict=True)
        except (OSError, RuntimeError):
            continue
        if not resolved.is_dir():
            continue
        key = str(resolved).lower() if sys.platform.startswith("win") else str(resolved)
        if key in seen:
            continue
        seen.add(key)
        roots.append((label, resolved))
    return roots


def _within(root: Path, candidate: str) -> bool:
    """True iff ``candidate`` resolves to a path inside ``root`` (no escape)."""
    try:
        real = os.path.realpath(candidate)
        return os.path.commonpath([str(root), real]) == str(root)
    except (OSError, ValueError):
        return False


def scan(min_age_seconds: int = DEFAULT_MIN_AGE_SECONDS):
    """Read-only preview of reclaimable temp files. Deletes nothing."""
    now = time.time()
    deadline = time.monotonic() + _DEADLINE_SECONDS
    roots_out, sample = [], []
    total_files = total_bytes = skipped_recent = scanned = 0
    truncated = False

    for label, root in _temp_roots():
        r_files = r_bytes = 0
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            if time.monotonic() > deadline or scanned >= _MAX_FILES:
                truncated = True
                break
            for name in filenames:
                scanned += 1
                full = os.path.join(dirpath, name)
                try:
                    st = os.lstat(full)
                except OSError:
                    continue
                if os.path.islink(full) or not os.path.isfile(full):
                    continue
                if (now - st.st_mtime) < min_age_seconds:
                    skipped_recent += 1
                    continue
                r_files += 1
                r_bytes += st.st_size
                if len(sample) < _MAX_SAMPLE:
                    sample.append({"path": full, "bytes": st.st_size,
                                   "age_hours": round((now - st.st_mtime) / 3600, 1)})
            if truncated:
                break
        roots_out.append({"label": label, "path": str(root), "files": r_files, "bytes": r_bytes})
        total_files += r_files
        total_bytes += r_bytes

    return {
        "ok": True,
        "platform": sys.platform,
        "min_age_hours": round(min_age_seconds / 3600, 2),
        "roots": roots_out,
        "total_files": total_files,
        "total_bytes": total_bytes,
        "skipped_recent": skipped_recent,
        "sample": sample,
        "truncated": truncated,
        "note": "Frees disk space only (not RAM). Preview — nothing was deleted.",
    }


def clean(min_age_seconds: int = DEFAULT_MIN_AGE_SECONDS, confirm: bool = False):
    """Delete stale temp files. Refuses unless ``confirm=True``.

    Server-authoritative: it re-enumerates the same safe roots rather than
    trusting any client-supplied path list, and verifies containment per file.
    """
    if confirm is not True:
        return {"ok": False, "error": "confirmation required",
                "note": "Call with confirm=true only after the user has approved the deletion."}

    now = time.time()
    deadline = time.monotonic() + _DEADLINE_SECONDS
    deleted_files = freed_bytes = scanned = 0
    failed = []
    empty_dirs_removed = 0

    for _label, root in _temp_roots():
        for dirpath, dirnames, filenames in os.walk(root, topdown=False, followlinks=False):
            if time.monotonic() > deadline or scanned >= _MAX_FILES:
                break
            for name in filenames:
                scanned += 1
                full = os.path.join(dirpath, name)
                try:
                    st = os.lstat(full)
                except OSError:
                    continue
                if os.path.islink(full) or not os.path.isfile(full):
                    continue  # never follow or delete symlinks
                if (now - st.st_mtime) < min_age_seconds:
                    continue
                if not _within(root, full):
                    continue  # defence-in-depth: must still be inside the temp root
                try:
                    size = st.st_size
                    os.unlink(full)
                    deleted_files += 1
                    freed_bytes += size
                except OSError as exc:
                    if len(failed) < _MAX_FAILED:
                        failed.append({"path": full, "error": type(exc).__name__})
            # tidy now-empty directories (never the root itself)
            if dirpath != str(root):
                try:
                    if not os.listdir(dirpath):
                        os.rmdir(dirpath)
                        empty_dirs_removed += 1
                except OSError:
                    pass

    return {
        "ok": True,
        "deleted_files": deleted_files,
        "freed_bytes": freed_bytes,
        "empty_dirs_removed": empty_dirs_removed,
        "failed_count": len(failed),
        "failed": failed,
        "note": "Freed disk space (not RAM). Files in use or protected were skipped.",
    }

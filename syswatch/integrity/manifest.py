#!/usr/bin/env python3
"""SYSWATCH shipped-file integrity manifest.

The intelligence layer can be compiled to a native binary, but the scan
engine is Bash and ships as readable scripts. Those scripts are the easiest
thing for an attacker to quietly edit on a host, so they get the strongest
cheap protection available: a signed hash manifest that the service checks
before it trusts them.

At build time `gen_manifest.py` records the SHA-256 of every protected file
and signs the whole manifest with the vendor key. At startup the service
re-hashes those files and verifies the signature. A changed script, a
swapped binary, or a missing file is caught.

Honest limit: an attacker who fully owns the host can regenerate a manifest
with their own key only if they also replace the embedded public key and
rebuild. They cannot forge the vendor signature. What this stops is silent
edits to shipped files on a running system. It is tamper-evidence, not an
unbreakable lock.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Iterable

MANIFEST_VERSION = 1

# Extensions and directories whose contents are security-relevant and should
# not change after packaging. Tuned to the SYSWATCH layout.
PROTECTED_SUFFIXES = (".sh", ".py")
# The Linux source distribution ships the complete syswatch runtime tree.
# Hash every Python and shell file under it, plus the command launchers.
PROTECTED_DIRS = ("syswatch", "bin")

# Files that are expected to differ per install or are generated, so they are
# never part of the signed set.
EXCLUDE_NAMES = frozenset({"manifest.json", "manifest.sig"})


def iter_protected_files(root: Path) -> Iterable[Path]:
    for rel in PROTECTED_DIRS:
        base = root / rel
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file():
                continue
            if path.name in EXCLUDE_NAMES:
                continue
            if path.suffix in PROTECTED_SUFFIXES or path.parent.name in ("core", "modules", "bin"):
                yield path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(65536), b""):
            h.update(block)
    return h.hexdigest()


def build_manifest(root: Path, build_id: str = "") -> dict:
    entries = {}
    for path in iter_protected_files(root):
        rel = path.relative_to(root).as_posix()
        entries[rel] = sha256_file(path)
    return {
        "v": MANIFEST_VERSION,
        "build": build_id,
        "count": len(entries),
        "files": dict(sorted(entries.items())),
    }


def canonical_manifest(manifest: dict) -> bytes:
    return json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")

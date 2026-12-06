#!/usr/bin/env python3
"""Runtime verification of the SYSWATCH integrity manifest.

Called once at service startup. Verifies the manifest signature against the
embedded build-integrity public key, then re-hashes every protected file and
compares. Returns a structured result the caller decides how to act on.

The build-integrity key is separate from the license key on purpose. The
integrity key can live in release CI, while the license signing key stays
offline with the vendor.
"""
from __future__ import annotations

import json
from pathlib import Path

try:
    from . import manifest as _m
except ImportError:  # pragma: no cover - flat sys.path style
    import sys as _sys
    _sys.path.insert(0, str(Path(__file__).resolve().parent))
    import manifest as _m  # type: ignore

try:
    from .. licensing import _ed25519_pure as _ed  # type: ignore
except Exception:  # pragma: no cover
    import sys as _sys
    _sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "licensing"))
    import _ed25519_pure as _ed  # type: ignore

# Replaced by `hardening/gen_manifest.py keygen`. Zero means "not provisioned",
# in which case verification is reported as unconfigured rather than failing
# a development checkout that never generated a manifest.
INTEGRITY_PUBLIC_KEY_HEX = "0000000000000000000000000000000000000000000000000000000000000000"


class IntegrityResult:
    def __init__(self, status: str, detail: str = "", mismatches=None):
        self.status = status            # ok | unconfigured | tampered | error
        self.detail = detail
        self.mismatches = mismatches or []

    @property
    def trusted(self) -> bool:
        return self.status in ("ok", "unconfigured")

    def to_dict(self) -> dict:
        return {"status": self.status, "detail": self.detail, "mismatches": self.mismatches}


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def verify(root: Path | None = None, public_key_hex: str = "") -> IntegrityResult:
    root = root or _repo_root()
    pub_hex = public_key_hex or INTEGRITY_PUBLIC_KEY_HEX

    manifest_path = root / "syswatch" / "integrity" / "manifest.json"
    sig_path = root / "syswatch" / "integrity" / "manifest.sig"

    try:
        public_key = bytes.fromhex(pub_hex)
    except ValueError:
        return IntegrityResult("error", "integrity public key is malformed")

    if public_key == bytes(32):
        return IntegrityResult("unconfigured", "no integrity key provisioned (development build)")

    if not manifest_path.is_file() or not sig_path.is_file():
        return IntegrityResult("unconfigured", "no integrity manifest shipped with this build")

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        signature = bytes.fromhex(sig_path.read_text(encoding="utf-8").strip())
    except Exception as exc:
        return IntegrityResult("error", f"manifest could not be read: {exc}")

    body = _m.canonical_manifest(manifest)
    if not _ed.verify(body, signature, public_key):
        return IntegrityResult("tampered", "manifest signature is not valid")

    mismatches = []
    for rel, expected in manifest.get("files", {}).items():
        target = root / rel
        if not target.is_file():
            mismatches.append({"file": rel, "problem": "missing"})
            continue
        actual = _m.sha256_file(target)
        if actual != expected:
            mismatches.append({"file": rel, "problem": "modified"})

    if mismatches:
        return IntegrityResult("tampered", f"{len(mismatches)} protected file(s) changed", mismatches)

    return IntegrityResult("ok", f"{manifest.get('count', 0)} protected files verified")


if __name__ == "__main__":
    import sys
    result = verify()
    print(json.dumps(result.to_dict(), indent=2))
    # ok and unconfigured exit 0; tampered/error exit non-zero
    raise SystemExit(0 if result.trusted else 1)

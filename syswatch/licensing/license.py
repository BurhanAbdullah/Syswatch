#!/usr/bin/env python3
"""SYSWATCH offline license verification.

A SYSWATCH license is a short signed token. The private signing key never
leaves the vendor. Each installed copy carries only the public key, embedded
below, and checks the token signature locally with no network call.

Design choices, stated plainly so nobody is surprised later:

* The community edition needs no license and always runs. This keeps the
  tool open for people to use.
* Pro and Enterprise features check for a valid, unexpired license that
  grants the feature. Missing or invalid license means those features stay
  off, not that the whole service dies.
* A monitoring tool that blinds itself over a license problem is worse than
  useless, so a bad or expired key degrades to community mode and logs a
  clear warning. It never crashes the service.

What this does NOT do, honestly: a determined attacker who already controls
the host can patch the check out of the code. That is true of every
client-side license system. The point is to stop casual copying and to make
paid editions a deliberate, signed act, not to be unbreakable.
"""
from __future__ import annotations

import base64
import json
import os
import time
from pathlib import Path
from typing import Optional

try:  # works both as a package and under the project's flat-import style
    from . import _ed25519_pure as _ed
except ImportError:  # pragma: no cover - exercised under flat sys.path
    import sys as _sys
    _sys.path.insert(0, str(Path(__file__).resolve().parent))
    import _ed25519_pure as _ed  # type: ignore

# Replaced with the real public key by `hardening/license_tool.py keygen`.
# The all-zero default means "no vendor key provisioned", so every license
# is rejected and only the community edition runs.
PUBLIC_KEY_HEX = "0000000000000000000000000000000000000000000000000000000000000000"

LICENSE_FORMAT = 1

COMMUNITY = "community"
PRO = "pro"
ENTERPRISE = "enterprise"

# Features that ship free in every copy.
COMMUNITY_FEATURES = frozenset({
    "telemetry",
    "dashboard",
    "scan",
    "correlation",
    "baseline",
})

# Features that require a paid license granting them.
PAID_FEATURES = frozenset({
    "containment",
    "prediction",
    "policy_engine",
    "multi_host",
    "priority_support",
})

DEFAULT_LICENSE_PATHS = (
    os.environ.get("SYSWATCH_LICENSE_FILE", ""),
    "/etc/syswatch/license.key",
    str(Path.home() / ".config" / "syswatch" / "license.key"),
)


def _b64url_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def canonical_payload(payload: dict) -> bytes:
    """Deterministic bytes for a payload, so signing and verifying agree."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


class License:
    def __init__(self, payload: dict, valid: bool, reason: str = ""):
        self.payload = payload
        self.valid = valid
        self.reason = reason

    @property
    def edition(self) -> str:
        if not self.valid:
            return COMMUNITY
        return self.payload.get("edition", COMMUNITY)

    @property
    def customer(self) -> str:
        return self.payload.get("cust", "")

    @property
    def expires(self) -> Optional[int]:
        return self.payload.get("exp")

    @property
    def granted_features(self) -> frozenset:
        if not self.valid:
            return COMMUNITY_FEATURES
        granted = set(COMMUNITY_FEATURES)
        granted.update(self.payload.get("feat", []))
        return frozenset(granted)

    def has_feature(self, name: str) -> bool:
        if name in COMMUNITY_FEATURES:
            return True
        return self.valid and name in self.granted_features

    def summary(self) -> dict:
        return {
            "edition": self.edition,
            "customer": self.customer,
            "valid": self.valid,
            "reason": self.reason,
            "expires": (
                time.strftime("%Y-%m-%d", time.gmtime(self.expires))
                if self.expires else "never"
            ),
            "features": sorted(self.granted_features),
        }


def community_license(reason: str = "no license installed") -> License:
    return License({"edition": COMMUNITY}, valid=False, reason=reason)


def parse_token(token: str, public_key_hex: str = "") -> License:
    """Verify a license token string and return a License.

    A failure never raises. It returns a community License with a reason,
    because the caller is a running security service.
    """
    public_key_hex = public_key_hex or PUBLIC_KEY_HEX
    try:
        public_key = bytes.fromhex(public_key_hex)
    except ValueError:
        return community_license("vendor public key is malformed")

    if public_key == bytes(32):
        return community_license("no vendor public key provisioned")

    token = token.strip()
    if token.count(".") != 1:
        return community_license("license token is malformed")

    body_b64, sig_b64 = token.split(".", 1)
    try:
        body = _b64url_decode(body_b64)
        signature = _b64url_decode(sig_b64)
        payload = json.loads(body.decode("utf-8"))
    except Exception:
        return community_license("license token could not be decoded")

    if not _ed.verify(body, signature, public_key):
        return community_license("license signature is not valid")

    if payload.get("v") != LICENSE_FORMAT:
        return community_license("unsupported license format version")

    exp = payload.get("exp")
    if exp is not None and time.time() > exp:
        return License(payload, valid=False, reason="license has expired")

    return License(payload, valid=True, reason="ok")


def load_license(path: str = "", public_key_hex: str = "") -> License:
    """Load and verify a license from the first path that exists."""
    candidates = [path] if path else [p for p in DEFAULT_LICENSE_PATHS if p]
    for candidate in candidates:
        try:
            p = Path(candidate)
            if p.is_file():
                return parse_token(p.read_text(encoding="utf-8"), public_key_hex)
        except OSError:
            continue
    return community_license()


# Process-wide cache so the service verifies once at startup, not per request.
_CACHED: Optional[License] = None


def current_license(refresh: bool = False) -> License:
    global _CACHED
    if _CACHED is None or refresh:
        _CACHED = load_license()
    return _CACHED


def require_feature(name: str) -> bool:
    """True if the current license permits the feature."""
    return current_license().has_feature(name)

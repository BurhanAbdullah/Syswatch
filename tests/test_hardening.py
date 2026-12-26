"""Tests for the SYSWATCH hardening layer.

Covers:
* the vendored Ed25519 against a vector cross-checked with libsodium,
* license issue, verify, feature gating, expiry and tamper rejection,
* the integrity manifest signing and tamper detection.

The Ed25519 vector was produced with PyNaCl (libsodium) from a fixed seed and
pinned here. If the vendored implementation ever stops matching it, these
tests fail loudly, which is exactly what we want for crypto we rely on.
"""
import base64
import importlib.util
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
LICENSING = REPO / "syswatch" / "licensing"
INTEGRITY = REPO / "syswatch" / "integrity"
for _p in (LICENSING, INTEGRITY):
    sys.path.insert(0, str(_p))

import _ed25519_pure as ed  # noqa: E402
import license as lic  # noqa: E402
import manifest as man  # noqa: E402


# --- Ed25519 pinned vector (cross-checked with libsodium/PyNaCl) ------------

VECTOR_SEED = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
VECTOR_MSG = b"SYSWATCH-LICENSE-TEST"
VECTOR_PK = bytes.fromhex("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8")
VECTOR_SIG = bytes.fromhex(
    "38065f71ca61a9a5913c6e45e93fcba6f844ded11fc2d293a260daad97422132"
    "c626eef877e7924fecf71fd6b9527282465038732d740260c057c2eafb77300c"
)


def test_ed25519_public_key_matches_reference():
    _, pub = ed.generate_keypair(VECTOR_SEED)
    assert pub == VECTOR_PK


def test_ed25519_signature_matches_reference():
    assert ed.sign(VECTOR_MSG, VECTOR_SEED) == VECTOR_SIG


def test_ed25519_verify_accepts_valid_and_rejects_tampered():
    assert ed.verify(VECTOR_MSG, VECTOR_SIG, VECTOR_PK) is True
    assert ed.verify(b"other message", VECTOR_SIG, VECTOR_PK) is False
    assert ed.verify(VECTOR_MSG, bytes(64), VECTOR_PK) is False


# --- Licensing --------------------------------------------------------------

def _issue(seed, **overrides):
    payload = {
        "v": lic.LICENSE_FORMAT,
        "cust": "Test Customer",
        "edition": lic.PRO,
        "feat": ["containment", "prediction"],
        "iat": int(time.time()),
        "exp": int(time.time()) + 3600,
        "lid": "deadbeef",
        "hosts": 1,
    }
    payload.update(overrides)
    body = lic.canonical_payload(payload)
    sig = ed.sign(body, seed)
    b64 = lambda raw: base64.urlsafe_b64encode(raw).decode().rstrip("=")
    return f"{b64(body)}.{b64(sig)}"


def test_license_valid_grants_paid_features():
    seed, pub = ed.generate_keypair(bytes(range(32)))
    token = _issue(seed)
    result = lic.parse_token(token, pub.hex())
    assert result.valid
    assert result.edition == lic.PRO
    assert result.has_feature("containment")      # granted paid feature
    assert result.has_feature("scan")             # community feature, always
    assert not result.has_feature("multi_host")   # paid, not granted


def test_license_rejected_under_wrong_key():
    seed, _ = ed.generate_keypair(bytes(range(32)))
    other_seed, other_pub = ed.generate_keypair(bytes(range(1, 33)))
    token = _issue(seed)
    result = lic.parse_token(token, other_pub.hex())
    assert not result.valid
    assert result.edition == lic.COMMUNITY


def test_license_expiry_is_enforced():
    seed, pub = ed.generate_keypair(bytes(range(32)))
    token = _issue(seed, exp=int(time.time()) - 10)
    result = lic.parse_token(token, pub.hex())
    assert not result.valid
    assert "expired" in result.reason


def test_license_tamper_is_detected():
    seed, pub = ed.generate_keypair(bytes(range(32)))
    token = _issue(seed)
    head, tail = token.split(".")
    flipped = ("A" if head[0] != "A" else "B") + head[1:]
    result = lic.parse_token(f"{flipped}.{tail}", pub.hex())
    assert not result.valid


def test_no_vendor_key_means_community_only():
    seed, _ = ed.generate_keypair(bytes(range(32)))
    token = _issue(seed)
    result = lic.parse_token(token, "0" * 64)
    assert not result.valid
    assert result.edition == lic.COMMUNITY


# --- Integrity manifest -----------------------------------------------------

def test_integrity_manifest_signs_and_detects_tamper(tmp_path):
    # Build a tiny protected tree.
    (tmp_path / "syswatch" / "core").mkdir(parents=True)
    script = tmp_path / "syswatch" / "core" / "engine.sh"
    script.write_text("#!/usr/bin/env bash\necho ok\n")

    m = man.build_manifest(tmp_path)
    assert m["count"] == 1
    body = man.canonical_manifest(m)

    seed, pub = ed.generate_keypair(bytes(range(32)))
    sig = ed.sign(body, seed)

    # Valid: signature verifies and hash matches.
    assert ed.verify(body, sig, pub)
    assert man.sha256_file(script) == m["files"]["syswatch/core/engine.sh"]

    # Tamper the script: recomputed hash no longer matches the signed manifest.
    script.write_text("#!/usr/bin/env bash\necho pwned\n")
    assert man.sha256_file(script) != m["files"]["syswatch/core/engine.sh"]


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))



def test_release_startup_refuses_unconfigured_integrity(monkeypatch, tmp_path):
    import startup
    class Result:
        status = "unconfigured"
        detail = "no signed manifest"
        mismatches = []
        def to_dict(self):
            return {"status": self.status}
    monkeypatch.setattr(startup._verify, "verify", lambda _root=None: Result())
    monkeypatch.setattr(startup._license, "current_license", lambda refresh=False: lic.community_license())
    monkeypatch.setenv("SYSWATCH_REQUIRE_INTEGRITY", "1")
    monkeypatch.setenv("SYSWATCH_ALLOW_TAMPER", "1")
    with pytest.raises(SystemExit) as exc:
        startup.run_startup_checks(tmp_path)
    assert exc.value.code == 3


def test_development_startup_can_run_without_manifest(monkeypatch, tmp_path):
    import startup
    class Result:
        status = "unconfigured"
        detail = "development checkout"
        mismatches = []
        def to_dict(self):
            return {"status": self.status}
    monkeypatch.setattr(startup._verify, "verify", lambda _root=None: Result())
    monkeypatch.setattr(startup._license, "current_license", lambda refresh=False: lic.community_license())
    monkeypatch.delenv("SYSWATCH_REQUIRE_INTEGRITY", raising=False)
    monkeypatch.delenv("SYSWATCH_ALLOW_TAMPER", raising=False)
    result = startup.run_startup_checks(tmp_path)
    assert result["integrity"]["status"] == "unconfigured"


def test_manifest_includes_extensionless_cli_launcher(tmp_path):
    (tmp_path / "bin").mkdir()
    launcher = tmp_path / "bin" / "syswatch"
    launcher.write_text("#!/usr/bin/env bash\necho safe\n", encoding="utf-8")
    manifest = man.build_manifest(tmp_path)
    assert "bin/syswatch" in manifest["files"]

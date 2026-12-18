"""Hybrid KEM, signatures, sealed export, negotiation and malformed-input handling."""
import os
import subprocess
import sys

import pytest

from conftest import ROOT, VECTORS
from syswatch.security import pq
from syswatch.security.errors import DecryptionError, FormatError, SignatureError


@pytest.fixture(scope="module")
def keys():
    sk, pk = pq.xwing_generate()
    signer = pq.CompositeSigner(os.urandom(32), os.urandom(32))
    return sk, pk, signer


def test_xwing_roundtrip_and_sizes(keys):
    sk, pk, _ = keys
    ss, ct = pq.xwing_encapsulate(pk)
    assert len(pk) == 1216 and len(ct) == 1120 and len(ss) == 32
    assert pq.xwing_decapsulate(sk, ct) == ss


def test_xwing_encapsulation_is_randomized(keys):
    _, pk, _ = keys
    assert pq.xwing_encapsulate(pk) != pq.xwing_encapsulate(pk)


@pytest.mark.parametrize("offset", [0, 500, 1087, 1088, 1119])
def test_xwing_invalid_ciphertext_yields_different_secret_or_error(keys, offset):
    sk, pk, _ = keys
    ss, ct = pq.xwing_encapsulate(pk)
    bad = bytearray(ct)
    bad[offset] ^= 0x01
    try:
        assert pq.xwing_decapsulate(sk, bytes(bad)) != ss  # ML-KEM implicit rejection
    except DecryptionError:
        pass  # degenerate X25519 point


def test_xwing_wrong_key_yields_different_secret(keys):
    _, pk, _ = keys
    other_sk, _ = pq.xwing_generate()
    ss, ct = pq.xwing_encapsulate(pk)
    assert pq.xwing_decapsulate(other_sk, ct) != ss


@pytest.mark.parametrize("bad", [b"", b"\0" * 1215, b"\0" * 1217])
def test_xwing_malformed_public_key(bad):
    with pytest.raises(FormatError):
        pq.xwing_encapsulate(bad)


def test_xwing_invalid_mlkem_component_rejected(keys):
    _, pk, _ = keys
    with pytest.raises(FormatError):
        pq.xwing_encapsulate(b"\xff" * 1184 + pk[1184:])  # coefficients >= q fail the FIPS 203 modulus check


@pytest.mark.parametrize("bad", [b"", b"\0" * 1119, b"\0" * 1121])
def test_xwing_malformed_ciphertext(keys, bad):
    with pytest.raises(FormatError):
        pq.xwing_decapsulate(keys[0], bad)


def test_xwing_bad_secret_key_length():
    with pytest.raises(FormatError):
        pq.xwing_public_key(b"\0" * 31)


def test_mldsa65_sign_verify_and_context_binding():
    seed = os.urandom(32)
    pk = pq.mldsa65_public_key(seed)
    sig = pq.mldsa65_sign(seed, b"msg", context=b"ctx-a")
    assert len(pk) == 1952 and len(sig) == 3309
    pq.mldsa65_verify(pk, sig, b"msg", context=b"ctx-a")
    for args in ((pk, sig, b"msg!", b"ctx-a"), (pk, sig, b"msg", b"ctx-b"), (pk, sig[:-1] + bytes([sig[-1] ^ 1]), b"msg", b"ctx-a"),
                 (pq.mldsa65_public_key(os.urandom(32)), sig, b"msg", b"ctx-a"), (pk, b"short", b"msg", b"ctx-a")):
        with pytest.raises(SignatureError):
            pq.mldsa65_verify(*args[:3], context=args[3])


def test_mldsa65_context_length_limit():
    with pytest.raises(FormatError):
        pq.mldsa65_sign(os.urandom(32), b"m", context=b"c" * 256)


def test_composite_requires_both_components(keys):
    _, _, signer = keys
    pk = signer.public_key()
    sig = signer.sign(b"evidence", context=b"t")
    pq.composite_verify(pk, sig, b"evidence", context=b"t")
    ed_broken = bytes([sig[0] ^ 1]) + sig[1:]
    ml_broken = sig[:-1] + bytes([sig[-1] ^ 1])
    for bad in (ed_broken, ml_broken, sig[:64] + os.urandom(3309), os.urandom(64) + sig[64:]):
        with pytest.raises(SignatureError):
            pq.composite_verify(pk, bad, b"evidence", context=b"t")
    with pytest.raises(SignatureError):
        pq.composite_verify(pk, sig, b"evidence", context=b"u")
    with pytest.raises(SignatureError):
        pq.composite_verify(pk[:-1], sig, b"evidence", context=b"t")


def test_sealed_export_roundtrip_signed_and_unsigned(keys):
    sk, pk, signer = keys
    data = os.urandom(100_000)
    assert pq.open_sealed(sk, pq.seal(pk, data)) == data
    signed = pq.seal(pk, data, signer=signer)
    assert pq.open_sealed(sk, signed, trusted_signer_pk=signer.public_key()) == data


def test_sealed_requires_signature_when_signer_pinned(keys):
    sk, pk, signer = keys
    with pytest.raises(SignatureError):
        pq.open_sealed(sk, pq.seal(pk, b"x"), trusted_signer_pk=signer.public_key())


def test_sealed_rejects_untrusted_signer(keys):
    sk, pk, signer = keys
    mallory = pq.CompositeSigner(os.urandom(32), os.urandom(32))
    with pytest.raises(SignatureError):
        pq.open_sealed(sk, pq.seal(pk, b"x", signer=mallory), trusted_signer_pk=signer.public_key())


def test_sealed_rejects_wrong_recipient(keys):
    _, pk, _ = keys
    other_sk, _ = pq.xwing_generate()
    with pytest.raises(DecryptionError):
        pq.open_sealed(other_sk, pq.seal(pk, b"x"))


@pytest.mark.parametrize("where", [5, 6, 40, 1200, -20, -1])
def test_sealed_tampering_rejected(keys, where):
    sk, pk, signer = keys
    blob = bytearray(pq.seal(pk, b"payload " * 10))
    blob[where] ^= 0x01
    with pytest.raises((DecryptionError, FormatError)):
        pq.open_sealed(sk, bytes(blob))


def test_sealed_signed_tampering_rejected(keys):
    sk, pk, signer = keys
    blob = bytearray(pq.seal(pk, b"payload", signer=signer))
    blob[1300] ^= 1
    with pytest.raises((SignatureError, DecryptionError)):
        pq.open_sealed(sk, bytes(blob), trusted_signer_pk=signer.public_key())


def test_sealed_version_mismatch_rejected(keys):
    sk, pk, _ = keys
    blob = bytearray(pq.seal(pk, b"x"))
    blob[4] = 2
    with pytest.raises(FormatError):
        pq.open_sealed(sk, bytes(blob))


def test_sealed_truncated(keys):
    with pytest.raises(FormatError):
        pq.open_sealed(keys[0], b"SWS1" + bytes(100))


def test_public_bundle_roundtrip_and_fingerprint_check(keys):
    _, pk, signer = keys
    import json
    bundle = pq.public_bundle(pk, signer.public_key())
    assert pq.load_public_bundle(json.dumps(bundle)) == (pk, signer.public_key())
    # Always change the tail: keys are random, so a tail that already reads "00" would make this a no-op.
    tail = bundle["kem"]["public_key"][-2:]
    bundle["kem"]["public_key"] = bundle["kem"]["public_key"][:-2] + ("11" if tail == "00" else "00")
    with pytest.raises(FormatError):
        pq.load_public_bundle(json.dumps(bundle))
    with pytest.raises(FormatError):
        pq.load_public_bundle("{")


def test_algorithm_negotiation_and_downgrade_refusal():
    assert pq.negotiate(pq.DEFAULT_KEM_PREFERENCE, ["ML-KEM-768", "X-Wing"]) == "X-Wing"
    assert pq.negotiate(pq.DEFAULT_KEM_PREFERENCE, ["ML-KEM-768"]) == "ML-KEM-768"
    assert pq.negotiate(pq.DEFAULT_SIG_PREFERENCE, ["ML-DSA-65", "Ed25519"]) == "ML-DSA-65"
    with pytest.raises(FormatError):
        pq.negotiate(("Ed25519",), ["Ed25519"])  # classical-only refused by default
    assert pq.negotiate(("Ed25519",), ["Ed25519"], require_post_quantum=False) == "Ed25519"
    with pytest.raises(FormatError):
        pq.negotiate(pq.DEFAULT_KEM_PREFERENCE, ["Unknown-KEM"])


def test_algorithm_identifiers_are_unique():
    assert len(set(pq.ALGORITHM_IDS.values())) == len(pq.ALGORITHM_IDS)


def test_cross_process_seal_and_open(tmp_path, keys):
    sk, pk, _ = keys
    (tmp_path / "pk").write_bytes(pk)
    code = ("import sys; sys.path.insert(0, sys.argv[1]); from syswatch.security import pq; "
            "open(sys.argv[3], 'wb').write(pq.seal(open(sys.argv[2], 'rb').read(), b'child sealed'))")
    subprocess.run([sys.executable, "-c", code, str(ROOT), str(tmp_path / "pk"), str(tmp_path / "blob")],
                   check=True, timeout=60)
    assert pq.open_sealed(sk, (tmp_path / "blob").read_bytes()) == b"child sealed"


def test_cross_platform_sealed_fixture_opens():
    """Sealed + signed on Linux with fixed TEST keys; every CI OS must open it."""
    sk = bytes(range(32))
    signer = pq.CompositeSigner(bytes(range(32, 64)), bytes(range(64, 96)))
    blob = (VECTORS / "sealed_kat.bin").read_bytes()
    assert pq.open_sealed(sk, blob, trusted_signer_pk=signer.public_key()) == b"SYSWATCH sealed cross-platform KAT"

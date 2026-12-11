"""AES-256-GCM / ChaCha20-Poly1305 envelope tests (Phase I.B)."""
import os
import subprocess
import sys

import pytest

from conftest import ROOT, VECTORS
from syswatch.security import aead
from syswatch.security.errors import DecryptionError, FormatError

CTX = b"syswatch/test/v1"
KEY = bytes(range(32))
KID = bytes(range(16))


def lookup(_kid):
    return KEY


# --- primitive known-answer tests (provider correctness) ----------------------

def test_aes_256_gcm_known_answer_gcm_spec_test_case_16():
    # McGrew & Viega, "The Galois/Counter Mode of Operation", Test Case 16 (AES-256, 96-bit IV, with AAD).
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key = bytes.fromhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
    iv = bytes.fromhex("cafebabefacedbaddecaf888")
    pt = bytes.fromhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                       "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
    aad = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    ct = bytes.fromhex("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                       "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662")
    tag = bytes.fromhex("76fc6ece0f4e1768cddf8853bb2d551b")
    assert AESGCM(key).encrypt(iv, pt, aad) == ct + tag


def test_chacha20_poly1305_known_answer_rfc8439_2_8_2():
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    key = bytes(range(0x80, 0xA0))
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
          b"sunscreen would be it.")
    out = ChaCha20Poly1305(key).encrypt(nonce, pt, aad)
    assert out[:16] == bytes.fromhex("d31a8d34648e60db7b86afbc53ef7ec2")
    assert out[-16:] == bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")


# --- envelope behaviour ---------------------------------------------------------

@pytest.mark.parametrize("alg", [aead.ALG_AES_256_GCM, aead.ALG_CHACHA20_POLY1305])
@pytest.mark.parametrize("plaintext", [b"", b"x", "unicode ✓ ünïcode 漢字".encode(), bytes(range(256)) * 4,
                                       os.urandom(4 * 1024 * 1024)], ids=["empty", "one", "unicode", "binary", "4MiB"])
def test_roundtrip(alg, plaintext):
    blob = aead.encrypt(KEY, KID, plaintext, context=CTX, algorithm=alg)
    assert len(blob) == aead.HEADER_BYTES + len(plaintext) + aead.TAG_BYTES
    assert aead.decrypt(lookup, blob, context=CTX) == plaintext


def test_large_input_64mib():
    data = os.urandom(64 * 1024 * 1024)
    assert aead.decrypt(lookup, aead.encrypt(KEY, KID, data, context=CTX), context=CTX) == data


def test_plaintext_limit_enforced(monkeypatch):
    monkeypatch.setattr(aead, "MAX_PLAINTEXT_BYTES", 10)
    with pytest.raises(FormatError):
        aead.encrypt(KEY, KID, b"x" * 11, context=CTX)


def test_wrong_key_rejected():
    blob = aead.encrypt(KEY, KID, b"secret", context=CTX)
    with pytest.raises(DecryptionError):
        aead.decrypt(lambda _k: os.urandom(32), blob, context=CTX)


def test_wrong_context_rejected():
    blob = aead.encrypt(KEY, KID, b"secret", context=CTX)
    with pytest.raises(DecryptionError):
        aead.decrypt(lookup, blob, context=b"syswatch/other/v1")


@pytest.mark.parametrize("region", ["ciphertext", "tag", "nonce", "key_id", "algorithm_swap"])
def test_tampering_rejected(region):
    blob = bytearray(aead.encrypt(KEY, KID, b"evidence record " * 8, context=CTX))
    if region == "ciphertext":
        blob[aead.HEADER_BYTES + 3] ^= 0x01
    elif region == "tag":
        blob[-1] ^= 0x80
    elif region == "nonce":
        blob[22] ^= 0x01
    elif region == "key_id":
        blob[6] ^= 0x01
    else:
        blob[5] = aead.ALG_CHACHA20_POLY1305
    with pytest.raises(DecryptionError):
        aead.decrypt(lookup, bytes(blob), context=CTX)


@pytest.mark.parametrize("blob", [b"", b"SWE1", b"XXXX" + bytes(60), b"SWE1\x02\x01" + bytes(60),
                                  b"SWE1\x01\x09" + bytes(60)], ids=["empty", "short", "magic", "version", "alg"])
def test_malformed_envelopes_rejected(blob):
    with pytest.raises(FormatError):
        aead.decrypt(lookup, blob, context=CTX)


def test_truncation_rejected():
    blob = aead.encrypt(KEY, KID, b"0123456789" * 10, context=CTX)
    with pytest.raises((DecryptionError, FormatError)):
        aead.decrypt(lookup, blob[:-1], context=CTX)


def test_no_partial_plaintext_on_failure():
    blob = bytearray(aead.encrypt(KEY, KID, b"A" * 1000, context=CTX))
    blob[-20] ^= 1
    with pytest.raises(DecryptionError) as info:
        aead.decrypt(lookup, bytes(blob), context=CTX)
    assert b"A" * 16 not in repr(info.value).encode()


def test_nonce_uniqueness_over_50000_encryptions():
    nonces = {aead.parse_header(aead.encrypt(KEY, KID, b"", context=CTX)).nonce for _ in range(50000)}
    assert len(nonces) == 50000


def test_invalid_key_and_context_sizes():
    with pytest.raises(FormatError):
        aead.encrypt(b"short", KID, b"x", context=CTX)
    with pytest.raises(FormatError):
        aead.encrypt(KEY, b"short", b"x", context=CTX)
    with pytest.raises(FormatError):
        aead.encrypt(KEY, KID, b"x", context=b"")
    with pytest.raises(FormatError):
        aead.encrypt(KEY, KID, b"x", context=b"c" * 256)


def test_envelope_known_answer_fixture_is_stable_across_platforms():
    """A committed envelope (fixed TEST key + nonce) must decrypt identically on every OS."""
    fixture = (VECTORS / "envelope_kat.bin").read_bytes()
    assert aead.encrypt(KEY, KID, b"SYSWATCH cross-platform KAT", context=CTX, nonce=bytes(12)) == fixture
    assert aead.decrypt(lookup, fixture, context=CTX) == b"SYSWATCH cross-platform KAT"


def test_cross_process_roundtrip(tmp_path):
    out = tmp_path / "blob"
    code = ("import sys; sys.path.insert(0, sys.argv[1]); from syswatch.security import aead; "
            "open(sys.argv[2], 'wb').write(aead.encrypt(bytes(range(32)), bytes(range(16)), b'from child', "
            "context=b'syswatch/test/v1'))")
    subprocess.run([sys.executable, "-c", code, str(ROOT), str(out)], check=True, timeout=60)
    assert aead.decrypt(lookup, out.read_bytes(), context=CTX) == b"from child"

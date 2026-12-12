"""Known-answer tests against official vectors (NIST ACVP; X-Wing draft).

Fixture provenance (repository, commit, path, licence) is recorded inside
each JSON file under tests/cryptography/vectors/.
"""
import pytest

from conftest import load_vectors
from syswatch.security import pq
from syswatch.security.errors import SignatureError

KEYGEN = load_vectors("acvp_mlkem768_keygen.json")
EKCHECK = load_vectors("acvp_mlkem768_ekcheck.json")
DSA_KEYGEN = load_vectors("acvp_mldsa65_keygen.json")
DSA_SIGVER = load_vectors("acvp_mldsa65_sigver.json")
XWING = load_vectors("xwing_draft_vectors.json")


def test_fixture_provenance_is_recorded():
    for doc in (KEYGEN, EKCHECK, DSA_KEYGEN, DSA_SIGVER, XWING):
        assert doc["source"].startswith("https://github.com/") and len(doc["commit"]) == 40 and doc["license"]


@pytest.mark.parametrize("vector", KEYGEN["tests"], ids=lambda t: f"tc{t['tcId']}")
def test_acvp_ml_kem_768_keygen(vector):
    from cryptography.hazmat.primitives.asymmetric import mlkem
    key = mlkem.MLKEM768PrivateKey.from_seed_bytes(bytes.fromhex(vector["d"] + vector["z"]))
    assert key.public_key().public_bytes_raw().hex().upper() == vector["ek"].upper()


@pytest.mark.parametrize("vector", EKCHECK["tests"], ids=lambda t: f"tc{t['tcId']}")
def test_acvp_ml_kem_768_encapsulation_key_check(vector):
    from cryptography.hazmat.primitives.asymmetric import mlkem
    ek = bytes.fromhex(vector["ek"])
    if vector["testPassed"]:
        mlkem.MLKEM768PublicKey.from_public_bytes(ek).encapsulate()
    else:
        with pytest.raises(ValueError):
            mlkem.MLKEM768PublicKey.from_public_bytes(ek)


@pytest.mark.parametrize("vector", DSA_KEYGEN["tests"], ids=lambda t: f"tc{t['tcId']}")
def test_acvp_ml_dsa_65_keygen(vector):
    assert pq.mldsa65_public_key(bytes.fromhex(vector["seed"])).hex().upper() == vector["pk"].upper()


@pytest.mark.parametrize("vector", DSA_SIGVER["tests"], ids=lambda t: f"tc{t['tcId']}-{t['testPassed']}")
def test_acvp_ml_dsa_65_sigver_external_pure(vector):
    args = (bytes.fromhex(vector["pk"]), bytes.fromhex(vector["signature"]), bytes.fromhex(vector["message"]))
    context = bytes.fromhex(vector["context"])
    if vector["testPassed"]:
        pq.mldsa65_verify(*args, context=context)
    else:
        with pytest.raises(SignatureError):
            pq.mldsa65_verify(*args, context=context)


def test_acvp_sigver_has_both_outcomes():
    outcomes = {t["testPassed"] for t in DSA_SIGVER["tests"]}
    assert outcomes == {True, False}


@pytest.mark.parametrize("index", range(len(XWING["tests"])))
def test_xwing_draft_vectors_keygen_and_decapsulation(index):
    v = XWING["tests"][index]
    sk, pk, ct, ss = (bytes.fromhex(v[k]) for k in ("sk", "pk", "ct", "ss"))
    assert sk == bytes.fromhex(v["seed"])
    assert pq.xwing_public_key(sk) == pk
    assert pq.xwing_decapsulate(sk, ct) == ss


def test_xwing_label_matches_draft():
    assert pq.XWING_LABEL == b"\\.//^\\"

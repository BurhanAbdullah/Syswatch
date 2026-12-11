"""Password-wrapped key backup and recovery."""
import json

import pytest

from syswatch.security import backup
from syswatch.security.errors import DecryptionError, FormatError, KeyStoreError
from syswatch.security.keystore import FileBackend, KeyRing

FAST = {"n": 2 ** 14, "r": 8, "p": 1}
PW = "correct horse battery staple"
CTX = b"syswatch/test/v1"


def test_backup_restore_recovers_all_history(tmp_path, ring):
    old = ring.encrypt(b"old evidence", context=CTX)
    ring.rotate()
    new = ring.encrypt(b"new evidence", context=CTX)
    blob = backup.export_backup(ring, PW, scrypt_params=FAST)
    assert PW.encode() not in blob
    fresh = KeyRing(tmp_path / "restored", FileBackend(tmp_path / "restored"))
    assert backup.restore_backup(fresh, blob, PW) == {"restored": 2, "already_present": 0}
    assert fresh.decrypt(old, context=CTX) == b"old evidence"
    assert fresh.decrypt(new, context=CTX) == b"new evidence"
    assert fresh.active_id() == ring.active_id()


def test_restore_is_idempotent(ring):
    blob = backup.export_backup(ring, PW, scrypt_params=FAST)
    assert backup.restore_backup(ring, blob, PW) == {"restored": 0, "already_present": 1}


def test_wrong_password_rejected(ring):
    blob = backup.export_backup(ring, PW, scrypt_params=FAST)
    with pytest.raises(DecryptionError):
        backup.read_backup(blob, "not the password at all")


@pytest.mark.parametrize("field", ["ciphertext", "nonce", "created", "kdf"])
def test_tampered_backup_rejected(ring, field):
    doc = json.loads(backup.export_backup(ring, PW, scrypt_params=FAST))
    if field == "kdf":
        doc["kdf"]["salt"] = "AAAAAAAAAAAAAAAAAAAAAA=="
    elif field == "created":
        doc["created"] += 1
    else:
        raw = bytearray(backup._unb64(doc[field]))
        raw[0] ^= 1
        doc[field] = backup._b64(bytes(raw))
    with pytest.raises(DecryptionError):
        backup.read_backup(json.dumps(doc).encode(), PW)


def test_weak_kdf_parameters_refused(ring):
    doc = json.loads(backup.export_backup(ring, PW, scrypt_params=FAST))
    doc["kdf"]["n"] = 2 ** 10
    with pytest.raises(FormatError):
        backup.read_backup(json.dumps(doc).encode(), PW)


def test_short_password_refused(ring):
    with pytest.raises(FormatError):
        backup.export_backup(ring, "short")


def test_malformed_backup_refused():
    for blob in (b"", b"{}", b"not json", json.dumps({"format": "x"}).encode()):
        with pytest.raises(FormatError):
            backup.read_backup(blob, PW)


def test_conflicting_key_material_refused(tmp_path, ring):
    blob = backup.export_backup(ring, PW, scrypt_params=FAST)
    kid = ring.active_id()
    other = KeyRing(tmp_path / "other", FileBackend(tmp_path / "other"))
    other.import_key(kid, "aead", "AES-256-GCM", "active", 0.0, b"\x01" * 32, make_active=True)
    with pytest.raises(KeyStoreError, match="collision"):
        backup.restore_backup(other, blob, PW)


def test_revoked_status_survives_restore(tmp_path, ring):
    kid = ring.active_id()
    ring.revoke(kid)
    ring.create("aead")
    fresh = KeyRing(tmp_path / "r", FileBackend(tmp_path / "r"))
    backup.restore_backup(fresh, backup.export_backup(ring, PW, scrypt_params=FAST), PW)
    assert fresh.info(kid).status == "revoked"

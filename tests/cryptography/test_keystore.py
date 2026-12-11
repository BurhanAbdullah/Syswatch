"""Key ring tests: creation, identification, rotation, revocation, corruption, restart, permissions."""
import json
import os
import sys

import pytest

from syswatch.security import _fs, aead
from syswatch.security.errors import DecryptionError, KeyNotFound, KeyRevoked, KeyStoreError
from syswatch.security.keystore import FileBackend, KeyRing, make_backend

CTX = b"syswatch/test/v1"
posix_only = pytest.mark.skipif(sys.platform.startswith("win"), reason="POSIX permission semantics")


def test_create_identify_and_encrypt(ring):
    kid = ring.active_id()
    assert len(kid) == 32 and int(kid, 16) >= 0
    blob = ring.encrypt(b"evidence", context=CTX)
    assert aead.parse_header(blob).key_id.hex() == kid
    assert ring.decrypt(blob, context=CTX) == b"evidence"


def test_key_ids_are_random_not_derived(tmp_path):
    ids = set()
    for n in range(5):
        r = KeyRing(tmp_path / f"k{n}", FileBackend(tmp_path / f"k{n}"))
        ids.add(r.create("aead"))
    assert len(ids) == 5


def test_rotation_keeps_history_decryptable(ring):
    old_kid = ring.active_id()
    old_blob = ring.encrypt(b"before rotation", context=CTX)
    new_kid = ring.rotate()
    assert new_kid != old_kid and ring.active_id() == new_kid
    assert ring.info(old_kid).status == "retired"
    assert ring.decrypt(old_blob, context=CTX) == b"before rotation"
    new_blob = ring.encrypt(b"after", context=CTX)
    assert aead.parse_header(new_blob).key_id.hex() == new_kid


def test_revocation_blocks_use_and_destroy_removes_material(ring, tmp_path):
    kid = ring.active_id()
    blob = ring.encrypt(b"x", context=CTX)
    ring.revoke(kid)
    with pytest.raises(KeyRevoked):
        ring.decrypt(blob, context=CTX)
    with pytest.raises(KeyNotFound):
        ring.active_id()
    assert (tmp_path / "keys" / "material" / f"{kid}.key").exists()
    ring.revoke(kid, destroy=True)
    assert not (tmp_path / "keys" / "material" / f"{kid}.key").exists()
    assert ring.info(kid).destroyed


def test_unknown_key_id_rejected(ring):
    blob = bytearray(ring.encrypt(b"x", context=CTX))
    blob[6:22] = os.urandom(16)
    with pytest.raises(KeyNotFound):
        ring.decrypt(bytes(blob), context=CTX)


def test_recovery_after_restart(tmp_path, ring):
    blob = ring.encrypt(b"persisted", context=CTX)
    reopened = KeyRing(tmp_path / "keys", FileBackend(tmp_path / "keys"))
    assert reopened.decrypt(blob, context=CTX) == b"persisted"


def test_corrupt_metadata_fails_closed(tmp_path, ring):
    path = tmp_path / "keys" / "keyring.json"
    path.write_text(path.read_text()[:-20])
    with pytest.raises(KeyStoreError):
        KeyRing(tmp_path / "keys", FileBackend(tmp_path / "keys")).active_id()


def test_tampered_metadata_fails_checksum(tmp_path, ring):
    path = tmp_path / "keys" / "keyring.json"
    doc = json.loads(path.read_text())
    kid = ring.active_id()
    doc["keys"][kid]["status"] = "retired"
    path.write_text(json.dumps(doc))
    with pytest.raises(KeyStoreError, match="checksum"):
        KeyRing(tmp_path / "keys", FileBackend(tmp_path / "keys")).list()


def test_truncated_key_material_rejected(tmp_path, ring):
    kid = ring.active_id()
    (tmp_path / "keys" / "material" / f"{kid}.key").write_bytes(b"short")
    with pytest.raises(KeyStoreError):
        ring.material(kid)


def test_missing_key_material_reported(tmp_path, ring):
    kid = ring.active_id()
    (tmp_path / "keys" / "material" / f"{kid}.key").unlink()
    with pytest.raises(KeyNotFound):
        ring.material(kid)


def test_backend_mismatch_rejected(tmp_path, ring):
    class Other(FileBackend):
        name = "other"
    with pytest.raises(KeyStoreError, match="backend"):
        KeyRing(tmp_path / "keys", Other(tmp_path / "keys")).list()


def test_interrupted_metadata_write_leaves_previous_state(tmp_path, ring, monkeypatch):
    before = (tmp_path / "keys" / "keyring.json").read_bytes()

    def boom(*_a, **_k):
        raise OSError("simulated power loss")
    monkeypatch.setattr(_fs.os, "replace", boom)
    with pytest.raises(OSError):
        ring.rotate()
    monkeypatch.undo()
    assert (tmp_path / "keys" / "keyring.json").read_bytes() == before
    assert not [p for p in (tmp_path / "keys").iterdir() if p.name.startswith(".keyring.json-")]
    assert KeyRing(tmp_path / "keys", FileBackend(tmp_path / "keys")).selftest()["ok"]


def test_selftest_reports_all_checks(ring):
    result = ring.selftest()
    assert result == {**result, "roundtrip": True, "tamper_rejected": True, "context_bound": True, "ok": True}


def test_rotation_due(ring, monkeypatch):
    assert not ring.rotation_due()
    import time
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 91 * 86400)
    assert ring.rotation_due()


@posix_only
def test_key_files_are_owner_only(tmp_path, ring):
    kid = ring.active_id()
    mode = (tmp_path / "keys" / "material" / f"{kid}.key").stat().st_mode & 0o777
    assert mode == 0o600
    assert (tmp_path / "keys" / "material").stat().st_mode & 0o077 == 0


@posix_only
def test_world_readable_key_file_refused(tmp_path, ring):
    kid = ring.active_id()
    os.chmod(tmp_path / "keys" / "material" / f"{kid}.key", 0o644)
    with pytest.raises(KeyStoreError, match="other users"):
        ring.material(kid)


@posix_only
def test_symlinked_key_file_refused(tmp_path, ring):
    kid = ring.active_id()
    path = tmp_path / "keys" / "material" / f"{kid}.key"
    real = tmp_path / "elsewhere.key"
    real.write_bytes(path.read_bytes())
    os.chmod(real, 0o600)
    path.unlink()
    path.symlink_to(real)
    with pytest.raises(KeyStoreError):
        ring.material(kid)


@posix_only
def test_group_writable_key_dir_refused(tmp_path):
    d = tmp_path / "keys"
    d.mkdir()
    os.chmod(d, 0o770)
    with pytest.raises(KeyStoreError, match="writable"):
        KeyRing(d, FileBackend(d)).create("aead")


def test_invalid_key_identifier_rejected(tmp_path):
    with pytest.raises(KeyStoreError):
        FileBackend(tmp_path).load("../../etc/passwd", 32)


def test_make_backend_defaults_and_unknown(tmp_path, monkeypatch):
    monkeypatch.delenv("SYSWATCH_KEY_BACKEND", raising=False)
    expected = "dpapi" if sys.platform.startswith("win") else "keychain" if sys.platform == "darwin" else "file"
    assert make_backend(None, tmp_path).name == expected
    with pytest.raises(KeyStoreError):
        make_backend("rot13", tmp_path)


def test_concurrent_rotation_from_processes_is_serialized(tmp_path, ring):
    import subprocess
    from conftest import ROOT
    code = ("import sys; sys.path.insert(0, sys.argv[1]); from pathlib import Path; "
            "from syswatch.security.keystore import KeyRing, FileBackend; "
            "d = Path(sys.argv[2]); r = KeyRing(d, FileBackend(d)); [r.rotate() for _ in range(5)]")
    procs = [subprocess.Popen([sys.executable, "-c", code, str(ROOT), str(tmp_path / "keys")]) for _ in range(4)]
    assert all(p.wait(timeout=120) == 0 for p in procs)
    keys = ring.list()
    assert len(keys) == 21
    assert sum(1 for k in keys if k.status == "active") == 1


def test_decrypt_after_rotation_with_wrong_context_still_fails(ring):
    blob = ring.encrypt(b"x", context=CTX)
    ring.rotate()
    with pytest.raises(DecryptionError):
        ring.decrypt(blob, context=b"syswatch/elsewhere/v1")


@posix_only
def test_group_readable_layout_for_service_account(tmp_path):
    """root:syswatch 2750 key dir: material dir 0750 (+setgid inherited), key files 0640."""
    import stat as st
    d = tmp_path / "keys"
    d.mkdir()
    os.chmod(d, 0o2750)
    ring = KeyRing(d, FileBackend(d, file_mode=0o640))
    kid = ring.create("aead")
    material = d / "material"
    assert material.stat().st_mode & 0o7777 == 0o2750
    assert (material / f"{kid}.key").stat().st_mode & 0o777 == 0o640
    assert (d / "keyring.json").stat().st_mode & 0o777 == 0o640
    assert ring.selftest()["ok"]
    assert not st.S_IMODE((material / f"{kid}.key").stat().st_mode) & 0o007

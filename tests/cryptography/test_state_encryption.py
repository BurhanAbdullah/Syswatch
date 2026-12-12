"""Opt-in encryption of the causal-engine evidence state (fail closed, no plaintext fallback)."""
import json
import os
import subprocess
import sys

import pytest

from conftest import ROOT

sys.path.insert(0, str(ROOT / "syswatch" / "agent"))
from causal_engine import Engine, StateDecryptionError  # noqa: E402

from syswatch.security.errors import KeyStoreError  # noqa: E402
from syswatch.security.keystore import FileBackend, KeyRing  # noqa: E402
from syswatch.security.state_codec import StateCodec, codec_from_environment  # noqa: E402

CTX = b"syswatch/agent-state/v1"


@pytest.fixture
def env(tmp_path, monkeypatch):
    keys, state = tmp_path / "keys", tmp_path / "state"
    state.mkdir()
    monkeypatch.setenv("SYSWATCH_KEY_DIR", str(keys))
    monkeypatch.setenv("SYSWATCH_KEY_BACKEND", "file")
    monkeypatch.setenv("SYSWATCH_STATE_DIR", str(state))
    monkeypatch.setenv("SYSWATCH_STATE_ENCRYPTION", "aes-256-gcm")
    ring = KeyRing(keys, FileBackend(keys))
    ring.create("aead")
    return ring, state


def test_state_is_encrypted_at_rest_and_readable_by_engine(env):
    ring, state = env
    e = Engine(state / "agent_state.json")
    e.ingest("new_port", "SECRET-DETAIL-4242")
    raw = (state / "agent_state.json").read_bytes()
    assert raw.startswith(b"SWE1") and b"SECRET-DETAIL-4242" not in raw and b"new_port" not in raw
    assert Engine(state / "agent_state.json").summary()["events"][0]["detail"] == "SECRET-DETAIL-4242"


def test_tampered_encrypted_state_fails_closed_without_overwrite(env):
    _, state = env
    path = state / "agent_state.json"
    Engine(path).ingest("new_port", "x")
    blob = bytearray(path.read_bytes())
    blob[-5] ^= 1
    path.write_bytes(bytes(blob))
    with pytest.raises(StateDecryptionError):
        Engine(path)
    assert path.read_bytes() == bytes(blob)  # evidence preserved for investigation
    assert not list(state.glob("agent_state.json.corrupt-*"))


def test_wrong_key_fails_closed(env, tmp_path, monkeypatch):
    _, state = env
    path = state / "agent_state.json"
    Engine(path).ingest("new_port", "x")
    other = tmp_path / "otherkeys"
    KeyRing(other, FileBackend(other)).create("aead")
    monkeypatch.setenv("SYSWATCH_KEY_DIR", str(other))
    with pytest.raises((StateDecryptionError, KeyStoreError)):
        Engine(path)


def test_legacy_plaintext_state_migrates_to_ciphertext(env):
    _, state = env
    path = state / "agent_state.json"
    path.write_text(json.dumps({"events": [{"ts": 1e12, "type": "new_port", "detail": "legacy"}]}))
    e = Engine(path)
    e.ingest("reverse_shell", "new")
    assert path.read_bytes().startswith(b"SWE1")
    assert {x["detail"] for x in Engine(path).summary()["events"]} == {"legacy", "new"}


def test_encryption_requested_without_key_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setenv("SYSWATCH_KEY_DIR", str(tmp_path / "empty"))
    monkeypatch.setenv("SYSWATCH_KEY_BACKEND", "file")
    monkeypatch.setenv("SYSWATCH_STATE_ENCRYPTION", "aes-256-gcm")
    with pytest.raises(KeyStoreError):
        Engine(tmp_path / "agent_state.json")
    assert not (tmp_path / "agent_state.json").exists()


def test_key_dir_inside_state_dir_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("SYSWATCH_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("SYSWATCH_KEY_DIR", str(tmp_path / "keys"))
    monkeypatch.setenv("SYSWATCH_KEY_BACKEND", "file")
    monkeypatch.setenv("SYSWATCH_STATE_ENCRYPTION", "aes-256-gcm")
    KeyRing(tmp_path / "keys", FileBackend(tmp_path / "keys")).create("aead")
    with pytest.raises(KeyStoreError, match="inside"):
        codec_from_environment(context=CTX)


def test_unknown_mode_rejected(env, monkeypatch):
    monkeypatch.setenv("SYSWATCH_STATE_ENCRYPTION", "rot13")
    with pytest.raises(KeyStoreError):
        codec_from_environment(context=CTX)


def test_chacha_mode(env, monkeypatch):
    ring, state = env
    monkeypatch.setenv("SYSWATCH_STATE_ENCRYPTION", "chacha20-poly1305")
    Engine(state / "s.json").ingest("new_port", "x")
    assert (state / "s.json").read_bytes()[5] == 0x02


def test_rotation_keeps_state_readable(env):
    ring, state = env
    path = state / "agent_state.json"
    Engine(path).ingest("new_port", "before")
    ring.rotate()
    e = Engine(path)
    e.ingest("reverse_shell", "after")
    assert len(Engine(path).summary()["events"]) == 2


def test_service_and_cli_processes_share_encrypted_state(env):
    _, state = env
    path = state / "agent_state.json"
    service = Engine(path)
    code = ("import sys; sys.path.insert(0, sys.argv[1]); from causal_engine import Engine; "
            "Engine(sys.argv[2]).ingest('new_port', 'from cli')")
    subprocess.run([sys.executable, "-c", code, str(ROOT / "syswatch" / "agent"), str(path)], check=True,
                   env=dict(os.environ), timeout=60)
    assert service.summary()["events"][-1]["detail"] == "from cli"


def test_codec_context_separation(env):
    ring, _ = env
    a = StateCodec(ring, context=b"syswatch/agent-state/v1")
    b = StateCodec(ring, context=b"syswatch/baseline/v1")
    from syswatch.security.errors import DecryptionError
    with pytest.raises(DecryptionError):
        b.decode(a.encode(b"{}"))

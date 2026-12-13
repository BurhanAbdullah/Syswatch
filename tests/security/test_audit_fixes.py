"""Regression tests for the security fixes in docs/audit/SYSWATCH_FULL_REPOSITORY_AUDIT.md."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from http.server import HTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "syswatch" / "agent"))
sys.path.insert(0, str(ROOT))

import causal_engine  # noqa: E402
from causal_engine import Engine, StateDecryptionError  # noqa: E402


# --- SW-2026-001: destructive legacy response engine -----------------------

def _stub(dir_: Path, name: str, body: str) -> None:
    path = dir_ / name
    path.write_text("#!/usr/bin/env bash\n" + body + "\n")
    path.chmod(0o755)


def test_response_engine_is_report_only_and_never_mutates_host(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    calls = tmp_path / "calls.log"
    for tool in ("sudo", "ufw", "iptables", "nft", "pkill", "killall"):
        _stub(bin_dir, tool, f'echo "{tool} $*" >> "{calls}"; exit 0')
    _stub(bin_dir, "ss", 'printf "tcp ESTAB 0 0 10.0.0.2:22 203.0.113.9:51515\\n"')
    _stub(bin_dir, "ps", 'printf "4242 bash bash -i\\n"')
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp_path)}
    script = ROOT / "syswatch" / "core" / "response_engine.sh"
    proc = subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr
    assert not calls.exists(), calls.read_text()
    assert "203.0.113.9" in proc.stdout and "no action taken" in proc.stdout
    assert "4242" in proc.stdout


def test_response_engine_source_contains_no_mutation_primitives():
    text = (ROOT / "syswatch" / "core" / "response_engine.sh").read_text()
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    for forbidden in ("ufw deny", "kill -9", "kill ", "sudo ", "iptables", "nft "):
        assert forbidden not in code, forbidden


# --- SW-2026-002: unauthenticated API must never bind off-loopback ---------

def _server_module():
    sys.path.insert(0, str(ROOT / "syswatch" / "api"))
    import server  # type: ignore
    return server


@pytest.mark.parametrize("host", ["127.0.0.1", "127.0.0.53", "::1", "[::1]", "localhost"])
def test_validate_bind_accepts_loopback(host):
    _server_module().validate_bind(host, 8080)


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.168.1.5", "10.0.0.1", "example.com", ""])
def test_validate_bind_refuses_non_loopback(host):
    with pytest.raises(SystemExit):
        _server_module().validate_bind(host, 8080)


@pytest.mark.parametrize("port", [0, -1, 65536, "8080"])
def test_validate_bind_refuses_invalid_port(port):
    with pytest.raises(SystemExit):
        _server_module().validate_bind("127.0.0.1", port)


def test_server_process_refuses_wildcard_bind(tmp_path):
    env = dict(os.environ, SYSWATCH_HOST="0.0.0.0", SYSWATCH_PORT="18089", SYSWATCH_STATE_DIR=str(tmp_path))
    proc = subprocess.run([sys.executable, str(ROOT / "syswatch" / "api" / "server.py")], env=env,
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode != 0
    assert "refusing to bind" in (proc.stdout + proc.stderr)


# --- SW-2026-003/004: causal engine state integrity -------------------------

@pytest.mark.parametrize("bad", ["", "a" * 65, "rm -rf /", "x;id", "../etc", "ty\npe", "ünïcode", None, 5])
def test_engine_rejects_invalid_signal_types(tmp_path, bad):
    with pytest.raises(ValueError):
        Engine(tmp_path / "s.json").ingest(bad, "x")


def test_engine_normalizes_cli_style_signal_type(tmp_path):
    assert Engine(tmp_path / "s.json").ingest("NEW-PORT", "x")["type"] == "new_port"


def test_engine_sanitizes_and_bounds_detail(tmp_path):
    e = Engine(tmp_path / "s.json").ingest("new_port", "a\x1b[31mred\nforged log line\x00" + "z" * 5000)
    assert "\x1b" not in e["detail"] and "\n" not in e["detail"] and "\x00" not in e["detail"]
    assert len(e["detail"]) == causal_engine.MAX_DETAIL_CHARS


def test_engine_bounds_pid_and_port(tmp_path):
    e = Engine(tmp_path / "s.json").ingest("new_port", "x", pid=-5, port=99999)
    assert e["pid"] == 0 and e["port"] == 0


def test_engine_writes_atomically_without_temp_leftovers(tmp_path):
    e = Engine(tmp_path / "s.json")
    for i in range(20):
        e.ingest("new_port", str(i))
    assert json.loads((tmp_path / "s.json").read_text())["events"]
    assert not list(tmp_path.glob(".agent_state-*"))


def test_corrupt_state_is_quarantined_not_silently_discarded(tmp_path):
    state = tmp_path / "s.json"
    state.write_text("{not json")
    e = Engine(state)
    quarantined = list(tmp_path.glob("s.json.corrupt-*"))
    assert len(quarantined) == 1 and quarantined[0].read_text() == "{not json"
    assert e.summary()["state_recovery"]["reason"].startswith("unparseable")


def test_invalid_events_in_state_are_dropped(tmp_path):
    state = tmp_path / "s.json"
    state.write_text(json.dumps({"events": [{"ts": "x", "type": "new_port"}, {"ts": 1.0, "type": "BAD TYPE"}, 7,
                                            {"ts": 2.0, "type": "new_port"}]}))
    assert len(Engine(state).events) == 1


def test_symlinked_state_is_refused(tmp_path):
    target = tmp_path / "elsewhere.json"
    target.write_text(json.dumps({"events": []}))
    link = tmp_path / "s.json"
    link.symlink_to(target)
    with pytest.raises(ValueError):
        Engine(link)


def test_service_instance_sees_signals_written_by_another_process(tmp_path):
    state = tmp_path / "s.json"
    service = Engine(state)
    assert not service.summary()["events"]
    code = ("import sys; sys.path.insert(0, sys.argv[1]); from causal_engine import Engine; "
            "e = Engine(sys.argv[2]); e.ingest('new_port', 'p'); e.ingest('reverse_shell', 'r')")
    subprocess.run([sys.executable, "-c", code, str(ROOT / "syswatch" / "agent"), str(state)], check=True,
                   env=dict(os.environ, SYSWATCH_STATE_DIR=str(tmp_path)), timeout=60)
    summary = service.summary()
    assert {e["type"] for e in summary["events"]} == {"new_port", "reverse_shell"}
    assert summary["chains"]


def test_concurrent_writers_do_not_lose_events(tmp_path):
    state = tmp_path / "s.json"
    code = ("import sys; sys.path.insert(0, sys.argv[1]); from causal_engine import Engine; "
            "e = Engine(sys.argv[2]); [e.ingest('new_port', sys.argv[3] + str(i)) for i in range(25)]")
    procs = [subprocess.Popen([sys.executable, "-c", code, str(ROOT / "syswatch" / "agent"), str(state), f"w{n}-"],
                              env=dict(os.environ, SYSWATCH_STATE_DIR=str(tmp_path))) for n in range(6)]
    assert all(p.wait(timeout=120) == 0 for p in procs)
    events = json.loads(state.read_text())["events"]
    assert len(events) == 150
    assert len({e["detail"] for e in events}) == 150


def test_encrypted_state_without_codec_fails_closed_and_is_preserved(tmp_path):
    state = tmp_path / "s.json"
    blob = b"SWE1" + os.urandom(64)
    state.write_bytes(blob)
    with pytest.raises(StateDecryptionError):
        Engine(state, codec=None)
    assert state.read_bytes() == blob


# --- SW-2026-005: legacy collector -------------------------------------------

def _load_collector():
    import importlib.util
    spec = importlib.util.spec_from_file_location("legacy_collector", ROOT / "syswatch" / "server" / "server.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_collector_refuses_non_loopback_bind(monkeypatch):
    mod = _load_collector()
    monkeypatch.setenv("SYSWATCH_COLLECTOR_HOST", "0.0.0.0")
    with pytest.raises(SystemExit):
        mod.bind_address()


def test_collector_rejects_malformed_and_oversized_input():
    mod = _load_collector()
    httpd = HTTPServer(("127.0.0.1", 0), mod.Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{httpd.server_address[1]}/telemetry"

    def post(body: bytes, headers=None):
        req = urllib.request.Request(url, data=body, method="POST", headers=headers or {})
        try:
            return urllib.request.urlopen(req, timeout=5).status
        except urllib.error.HTTPError as exc:
            return exc.code

    try:
        assert post(b'{"cpu": 5, "memory": 10, "connections": 3}') == 200
        assert post(b"not json") == 400
        assert post(b'{"cpu": "1; rm -rf /"}') == 400
        assert post(b'{"evil": 1}') == 400
        assert post(b"x" * (mod.MAX_BODY_BYTES + 1)) == 413
        for _ in range(mod.MAX_EVENTS + 50):
            mod.events.append({"cpu": 1})
        assert len(mod.events) == mod.MAX_EVENTS
    finally:
        httpd.shutdown()


# --- SW-2026-006: dashboard output encoding ----------------------------------

def test_dashboard_escapes_all_html_metacharacters_and_status_values():
    html = (ROOT / "web" / "index.html").read_text()
    assert "replaceAll('&','&amp;')" in html and "&quot;" in html and "&#39;" in html
    assert "${escapeText(value)}" in html and "${escapeText(label)}" in html


# --- SW-2026-004: signal bridge privilege drop -------------------------------

def test_signal_bridges_drop_root_to_service_account():
    for rel in ("bin/syswatch", "install.sh", "packaging/build_deb.sh"):
        assert "runuser -u syswatch" in (ROOT / rel).read_text(), rel


# --- SW-2026-009: repository hygiene -----------------------------------------

def test_no_runtime_artifacts_are_tracked():
    try:
        tracked = subprocess.run(["git", "-C", str(ROOT), "ls-files"], capture_output=True, text=True,
                                 check=True, timeout=30).stdout.splitlines()
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("not a git checkout")
    bad = [p for p in tracked if p.endswith((".pyc", ".db", ".log")) or "__pycache__/" in p]
    assert not bad, bad


# --- SW-2026-008: behavioural baseline temp-file handling ---------------------

def test_baseline_save_ignores_planted_tmp_symlink(tmp_path):
    from behavioral_baseline import Baseline  # type: ignore
    victim = tmp_path / "victim.txt"
    victim.write_text("original")
    state = tmp_path / "baseline.json"
    (tmp_path / "baseline.tmp").symlink_to(victim)
    baseline = Baseline(state)
    baseline.observe({"cpu": 1, "memory": 2, "disk": 3, "processes": 4, "ports": [], "load": {"1m": 0}})
    assert victim.read_text() == "original"
    assert json.loads(state.read_text())["samples"]


def test_api_handler_errors_return_500_and_agent_errors_fail_closed(tmp_path, monkeypatch):
    server = _server_module()
    monkeypatch.setattr(server, "metrics", lambda: 1 / 0)
    def broken():
        raise RuntimeError("authentication failed")
    monkeypatch.setattr(server, "agent_summary", broken)
    logs = []
    monkeypatch.setattr(server.Handler, "log_message", lambda self, fmt, *a: logs.append(fmt % a))
    httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        with pytest.raises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(base + "/api/metrics", timeout=5)
        assert err.value.code == 500 and b"ZeroDivisionError" in err.value.read()
        agent = json.loads(urllib.request.urlopen(base + "/api/agent", timeout=5).read())
        assert agent["level"] == "UNKNOWN" and "authentication failed" in agent["error"]
        assert any("ZeroDivisionError" in line for line in logs)
    finally:
        httpd.shutdown()


# --- SW-2026-007: protected-state key can live outside the state directory ----

def test_protected_state_key_outside_state_directory(tmp_path):
    from protected_state_store import ProtectedStateStore  # type: ignore
    store = ProtectedStateStore(tmp_path / "state", key_directory=tmp_path / "keys")
    store.save({"v": 1})
    assert not (tmp_path / "state" / "state.key").exists()
    assert (tmp_path / "keys" / "state.key").exists()
    assert ProtectedStateStore(tmp_path / "state", key_directory=tmp_path / "keys").load() == {"v": 1}
    assert ProtectedStateStore(tmp_path / "state", key_directory=tmp_path / "keys").check()["integrity"] == "PASS"
    with pytest.raises(ValueError):  # a copy of the state directory alone cannot be verified
        ProtectedStateStore(tmp_path / "state").load()
    with pytest.raises(ValueError):
        ProtectedStateStore(tmp_path / "state", key_directory=tmp_path / "state" / "keys")


# --- Ephemeral "no data saved to disk" mode ----------------------------------

def test_ephemeral_mode_writes_nothing_to_disk(tmp_path, monkeypatch):
    monkeypatch.setenv("SYSWATCH_STATE_EPHEMERAL", "1")
    state = tmp_path / "sub" / "agent_state.json"
    e = Engine(state)
    assert e.ephemeral is True
    e.ingest("new_port", "p")
    e.ingest("reverse_shell", "r")
    assert e.summary()["chains"]  # correlation still works in memory
    # Nothing was created anywhere under tmp_path: no state file, no dir, no lock, no temp.
    assert list(tmp_path.rglob("*")) == []


def test_ephemeral_does_not_read_existing_state(tmp_path, monkeypatch):
    state = tmp_path / "agent_state.json"
    Engine(state).ingest("new_port", "persisted-marker")  # normal mode writes it
    assert state.exists()
    monkeypatch.setenv("SYSWATCH_STATE_EPHEMERAL", "1")
    fresh = Engine(state)
    assert fresh.summary()["events"] == []  # ignores on-disk state
    before = state.read_bytes()
    fresh.ingest("new_port", "x")
    assert state.read_bytes() == before  # and never writes to it


def test_ephemeral_explicit_flag_overrides_env(tmp_path, monkeypatch):
    monkeypatch.setenv("SYSWATCH_STATE_EPHEMERAL", "1")
    e = Engine(tmp_path / "s.json", ephemeral=False)
    assert e.ephemeral is False
    e.ingest("new_port", "x")
    assert (tmp_path / "s.json").exists()


def test_api_post_rejects_oversized_body(tmp_path, monkeypatch):
    server = _server_module()
    monkeypatch.setattr(server.Handler, "log_message", lambda *a: None)
    httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]
    import http.client

    def post(cl):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request("POST", "/api/scan", body=b"", headers={"Host": f"127.0.0.1:{port}", "Content-Length": str(cl)})
        # send no actual body; we only care that the declared length is rejected before any read
        try:
            return c.getresponse().status
        finally:
            c.close()

    try:
        assert post(10 * 1024 * 1024) == 413
        assert post(server.MAX_POST_BODY_BYTES + 1) == 413
    finally:
        httpd.shutdown()

"""Windows adapter: parser tests run everywhere; runtime tests only on real Windows."""
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "syswatch" / "agent"))

from syswatch import platform_windows as win  # noqa: E402

on_windows = pytest.mark.skipif(not sys.platform.startswith("win"), reason="requires a real Windows host")

NETSTAT = """
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1000
  TCP    10.1.0.4:49800         20.42.65.92:443        ESTABLISHED     4242
  TCP    127.0.0.1:8080         127.0.0.1:50100        ESTABLISHED     77
  TCP    [::1]:8080             [::1]:50101            ESTABLISHED     77
  UDP    0.0.0.0:5353           *:*                                    2000
  UDP    10.1.0.4:5050          8.8.8.8:53                             2001
"""


def test_connection_lines_parse_netstat(monkeypatch):
    monkeypatch.setattr(win, "_run", lambda *a, **k: NETSTAT)
    import network_intelligence as ni
    result = ni.collect(resolv_path=str(ROOT / "does-not-exist"), ss_text=win.connection_lines())
    peers = {(c["peer"]["address"], c["peer"]["port"]) for c in result["connections"]}
    assert ("20.42.65.92", 443) in peers and ("::1", 50101) in peers and ("8.8.8.8", 53) in peers
    assert ("0.0.0.0", 0) not in peers
    assert result["summary"]["public_unassessed"] == 2


def test_nameserver_parser_handles_continuations_and_noise():
    text = ("   DNS Servers . . . . . . . . . . . : 10.0.0.53\n"
            "                                       fe80::1%12\n"
            "   NetBIOS over Tcpip. . . . . . . . : Enabled\n"
            "   DNS Servers . . . . . . . . . . . : not-an-ip\n")
    assert win.nameservers(text) == ["10.0.0.53", "fe80::1%12"]


def test_platform_runtime_replaces_linux_collectors(monkeypatch, tmp_path):
    monkeypatch.setenv("SYSWATCH_STATE_DIR", str(tmp_path))
    from syswatch import platform_runtime
    from syswatch.api import server
    import types
    fake = types.SimpleNamespace(**{k: getattr(server, k) for k in ("metrics", "network_intelligence",
                                                                     "filesystem_behavior", "run_scan")},
                                 __file__=server.__file__)
    platform_runtime.configure(fake, "windows")
    assert fake.metrics is win.metrics
    # Windows/macOS now use the native cross-platform posture scan, not a stub.
    from syswatch import scan as _scan
    assert fake.run_scan is _scan.run_scan


@on_windows
def test_live_windows_metrics_and_processes():
    m = win.metrics()
    assert "Windows" in m["platform"] and 0 <= m["cpu"] <= 100 and 0 <= m["memory"] <= 100
    assert m["uptime_seconds"] > 0 and m["processes"] > 5
    procs = win.process_lineage(1000)
    assert procs and all(isinstance(p["ppid"], int) for p in procs)
    me = [p for p in procs if p["pid"] == os.getpid()]
    assert me and me[0]["ppid"] == os.getppid() and me[0]["exe"].lower().endswith("python.exe")
    native = win._toolhelp_processes(1000)
    assert native and len(native) == len(procs)  # Toolhelp32 path, not the PowerShell fallback
    assert m["firewall"]["backend"] == "windows-defender-firewall"


@on_windows
def test_live_windows_network_and_filesystem(monkeypatch, tmp_path):
    monkeypatch.setenv("SYSWATCH_STATE_DIR", str(tmp_path))
    from syswatch import platform_runtime
    import types
    from syswatch.api import server
    ns = types.SimpleNamespace(__file__=server.__file__)
    platform_runtime.configure(ns, "windows")
    net = ns.network_intelligence()
    assert net["source"] == "windows-netstat" and isinstance(net["connections"], list)
    fs = ns.filesystem_behavior()
    assert "files_observed" in fs


@on_windows
@pytest.mark.parametrize("scope", ["user", "machine"])
def test_dpapi_roundtrip_and_keyring(tmp_path, scope):
    pytest.importorskip("cryptography")
    from syswatch.security.keystore import DPAPIBackend, KeyRing
    backend = DPAPIBackend(tmp_path, scope=scope)
    ring = KeyRing(tmp_path, backend)
    kid = ring.create("aead")
    blob_path = tmp_path / "material" / f"{kid}.dpapi"
    assert blob_path.exists() and len(blob_path.read_bytes()) > 100
    assert ring.selftest()["ok"]
    data = ring.encrypt(b"windows evidence", context=b"syswatch/test/v1")
    assert KeyRing(tmp_path, DPAPIBackend(tmp_path, scope=scope)).decrypt(data, context=b"syswatch/test/v1") == b"windows evidence"
    raw = bytearray(blob_path.read_bytes())
    raw[-1] ^= 1
    blob_path.write_bytes(bytes(raw))
    from syswatch.security.errors import KeyStoreError
    with pytest.raises(KeyStoreError):
        ring.material(kid)


@on_windows
def test_windows_service_module_loads():
    from syswatch import windows_service
    assert windows_service.SERVICE_NAME == "SYSWATCH"
    assert windows_service.run_as_service(lambda ready: None, lambda: None) == 2  # not started by the SCM


@on_windows
def test_key_directories_inherit_parent_acl(tmp_path):
    """Keys written by an Administrator must stay readable by the service SID via inheritance."""
    pytest.importorskip("cryptography")
    import subprocess
    from syswatch.security.keystore import DPAPIBackend, KeyRing
    subprocess.run(["icacls", str(tmp_path), "/grant", "*S-1-5-19:(OI)(CI)RX"], check=True, capture_output=True)
    ring = KeyRing(tmp_path / "keys", DPAPIBackend(tmp_path / "keys"))
    ring.create("aead")
    for target in (tmp_path / "keys", tmp_path / "keys" / "material"):
        acl = subprocess.run(["icacls", str(target)], capture_output=True, text=True, check=True).stdout
        assert "LOCAL SERVICE" in acl.upper(), acl

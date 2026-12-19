"""macOS adapter: parser tests run everywhere; runtime tests only on real macOS."""
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "syswatch" / "agent"))

from syswatch import platform_macos as mac  # noqa: E402

on_macos = pytest.mark.skipif(sys.platform != "darwin", reason="requires a real macOS host")

NETSTAT_TCP = """Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  192.168.1.5.52344      17.57.144.10.443       ESTABLISHED
tcp6       0      0  fe80::1%lo0.8080       fe80::1%lo0.50000      ESTABLISHED
tcp4       0      0  *.22                   *.*                    LISTEN
tcp4       0      0  127.0.0.1.8080         127.0.0.1.50001        TIME_WAIT
"""


@pytest.mark.parametrize("value,expected", [("192.168.1.5.443", "192.168.1.5:443"), ("*.22", "0.0.0.0:22"),
                                            ("fe80::1%en0.22", "[fe80::1]:22"), ("*.*", None), ("bogus", None)])
def test_bsd_endpoint(value, expected):
    assert mac._bsd_endpoint(value) == expected


def test_connection_lines(monkeypatch):
    monkeypatch.setattr(mac, "_run", lambda args, timeout=3: NETSTAT_TCP if "tcp" in args else "")
    import network_intelligence as ni
    result = ni.collect(resolv_path=str(ROOT / "missing"), ss_text=mac.connection_lines())
    peers = {(c["peer"]["address"], c["peer"]["port"]) for c in result["connections"]}
    assert peers == {("17.57.144.10", 443), ("fe80::1", 50000)}


def test_memory_parser(monkeypatch):
    vm = ("Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free:  100000.\n"
          "Pages active: 300000.\nPages inactive: 100000.\nPages speculative: 0.\nPages purgeable: 0.\n")
    monkeypatch.setattr(mac, "_sysctl", lambda name: str(16384 * 1_000_000))
    monkeypatch.setattr(mac, "_run", lambda *a, **k: vm)
    assert mac.memory_percent() == 80.0


def test_process_parser(monkeypatch):
    ps = ("    1     0 Ss   root     Thu Dec 10 09:00:00 2026 /sbin/launchd\n"
          "  501     1 S    _syswatch Thu Dec 10 09:01:00 2026 /Library/Application Support/SYSWATCH/app/syswatch\n")
    monkeypatch.setattr(mac, "_run", lambda *a, **k: ps)
    procs = mac.process_lineage()
    assert procs[1]["user"] == "_syswatch" and procs[1]["exe"].endswith("SYSWATCH/app/syswatch")
    assert procs[1]["name"] == "syswatch" and procs[1]["start_time"] > 0


def test_process_list_keeps_launchd_when_truncated():
    # ps can list launchd (PID 1) after many other processes. The limit must not drop it.
    rows = "".join(f"{pid:>5}     1 S    user     Thu Dec 10 09:00:00 2026 /usr/bin/app{pid}\n"
                   for pid in range(2, 400))
    ps = rows + "    1     0 Ss   root     Thu Dec 10 09:00:00 2026 /sbin/launchd\n"
    procs = mac._parse_ps(ps, 250)
    assert len(procs) == 250
    assert any(p["pid"] == 1 for p in procs)


@on_macos
def test_live_macos_metrics():
    m = mac.metrics()
    assert m["platform"].startswith("Darwin") and 0 <= m["cpu"] <= 100 and 0 < m["memory"] <= 100
    assert m["uptime_seconds"] > 0 and m["processes"] > 10
    assert m["firewall"]["backend"] == "macos-application-firewall"
    assert any(i["name"].startswith("lo") for i in m["interfaces"])
    procs = mac.process_lineage(500)
    assert any(p["pid"] == 1 for p in procs)


@on_macos
def test_live_macos_network_and_filesystem(monkeypatch, tmp_path):
    monkeypatch.setenv("SYSWATCH_STATE_DIR", str(tmp_path))
    import types
    from syswatch import platform_runtime
    from syswatch.api import server
    ns = types.SimpleNamespace(__file__=server.__file__)
    platform_runtime.configure(ns, "macos")
    assert ns.network_intelligence()["source"] == "macos-netstat"
    marker = Path("/private/tmp") / f"syswatch-fs-test-{os.getpid()}"
    ns.filesystem_behavior()
    marker.write_text("x")
    try:
        result = ns.filesystem_behavior()
        assert str(marker) in str(result["events"]["created"])
    finally:
        marker.unlink()


@on_macos
def test_keychain_backend_with_temporary_keychain(tmp_path, monkeypatch):
    pytest.importorskip("cryptography")
    import secrets
    from syswatch.security.keystore import KeychainBackend, KeyRing
    keychain = str(tmp_path / "syswatch-test.keychain-db")
    password = secrets.token_hex(16)
    subprocess.run(["/usr/bin/security", "-i"], input=f'create-keychain -p {password} "{keychain}"\n'
                   f'unlock-keychain -p {password} "{keychain}"\n', text=True, check=True, timeout=30)
    try:
        ring = KeyRing(tmp_path / "meta", KeychainBackend(keychain))
        kid = ring.create("aead")
        assert ring.selftest()["ok"]
        blob = ring.encrypt(b"mac evidence", context=b"syswatch/test/v1")
        assert KeyRing(tmp_path / "meta", KeychainBackend(keychain)).decrypt(blob, context=b"syswatch/test/v1") == b"mac evidence"
        listing = subprocess.run(["/usr/bin/security", "dump-keychain", keychain], capture_output=True, text=True).stdout
        assert kid in listing
        ring.revoke(kid, destroy=True)
        from syswatch.security.errors import KeyNotFound, KeyRevoked
        with pytest.raises((KeyNotFound, KeyRevoked)):
            ring.material(kid)
    finally:
        subprocess.run(["/usr/bin/security", "delete-keychain", keychain], timeout=30)

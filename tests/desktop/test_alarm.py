"""Threat alarm: pure logic tests (no OS notification is actually shown)."""
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from syswatch.desktop import alarm  # noqa: E402


def chain(name="reverse shell", confidence=0.9, last_seen=1000.0, signals=None):
    return {"name": name, "stage": "Command & Control", "confidence": confidence, "last_seen": last_seen,
            "tactic": "MITRE ATT&CK mapped behavioral chain", "signals": signals or []}


def test_find_ip_accepts_valid_addresses_only():
    assert alarm.find_ip("connected to 203.0.113.7 on 443") == "203.0.113.7"
    assert alarm.find_ip("from 10.0.0.1:443") == "10.0.0.1"
    assert alarm.find_ip("peer 2001:db8::1 seen") == "2001:db8::1"
    assert alarm.find_ip("version 999.999.1.1 build") is None
    assert alarm.find_ip("no address here") is None
    assert alarm.find_ip("") is None


def test_describe_chain_reports_what_where_and_ip():
    c = chain(signals=[{"type": "reverse_shell", "pid": 4242, "port": 0, "detail": "bash to 198.51.100.9"},
                       {"type": "outbound_c2", "pid": 4242, "port": 4444, "detail": "beacon"}])
    a = alarm.describe_chain(c)
    assert a["title"] == "SYSWATCH alert: reverse shell"
    assert "Command & Control" in a["what"]
    assert a["where"] == "process 4242, port 4444"
    assert a["ip"] == "198.51.100.9"


def test_describe_chain_never_invents_an_ip_or_location():
    a = alarm.describe_chain(chain(signals=[{"type": "new_port", "pid": 0, "port": 2222, "detail": "port opened"}]))
    assert a["ip"] == "not identified"
    assert a["where"] == "port 2222"
    assert alarm.describe_chain(chain(signals=[]))["where"] == "not identified"


def test_new_alarms_respects_threshold_and_announces_once():
    seen = set()
    low = chain(name="weak", confidence=0.4)
    high = chain(name="strong", confidence=0.9)
    assert [a["title"] for a in alarm.new_alarms([low, high], seen)] == ["SYSWATCH alert: strong"]
    assert alarm.new_alarms([low, high], seen) == []  # same chain, same time: not repeated


def test_new_alarms_announces_again_when_the_chain_changes():
    seen = set()
    alarm.new_alarms([chain(last_seen=1000.0)], seen)
    assert len(alarm.new_alarms([chain(last_seen=1010.0)], seen)) == 1


def test_notify_command_per_platform():
    win = alarm.notify_command("win32", "t", "b")
    assert win[0] == "powershell.exe" and "$env:SYSWATCH_ALERT_BODY" in win[-1]
    mac = alarm.notify_command("darwin", "t", "b")
    assert mac[0] == "/usr/bin/osascript" and mac[-2:] == ["t", "b"]
    assert alarm.notify_command("linux", "t", "b") is None


def test_notify_passes_text_as_data_not_script(monkeypatch):
    captured = {}
    def runner(cmd, env=None, **_k):
        captured["cmd"], captured["env"] = cmd, env
    assert alarm.notify("title '; rm -rf /", "body $(whoami)", platform="win32", runner=runner) is True
    assert "rm -rf" not in " ".join(captured["cmd"])
    assert captured["env"]["SYSWATCH_ALERT_TITLE"] == "title '; rm -rf /"


def test_notify_returns_false_without_a_notifier():
    assert alarm.notify("t", "b", platform="linux", runner=lambda *a, **k: None) is False


def test_alarm_loop_survives_failures_and_sends_alerts():
    stop = threading.Event()
    sent = []
    calls = {"n": 0}
    def fetch():
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError("dashboard restarting")
        stop.set()
        return [chain(name="strong", confidence=0.9)]
    alarm.run_alarm_loop(fetch, stop, interval=0, notifier=lambda t, b: sent.append((t, b)) or True)
    assert calls["n"] == 2
    assert sent and sent[0][0] == "SYSWATCH alert: strong" and "IP: not identified" in sent[0][1]

"""Cross-platform posture scan: parsing, summarising and result shape."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from syswatch import scan  # noqa: E402


def test_summarize_prioritises_failures():
    checks = [
        {"name": "a", "status": "OK", "detail": ""},
        {"name": "b", "status": "WARN", "detail": ""},
        {"name": "c", "status": "FAIL", "detail": ""},
    ]
    summary, fails, warns = scan.summarize(checks)
    assert fails == 1 and warns == 1
    assert "need attention" in summary


def test_summarize_clean_and_empty():
    assert scan.summarize([])[0].startswith("No posture checks")
    ok = [{"name": "x", "status": "OK", "detail": ""}]
    assert "healthy" in scan.summarize(ok)[0]


def test_windows_scan_parses_native_output(monkeypatch):
    outputs = iter([
        (0, "RT=True;AV=True;SIGAGE=1;QUICK=0;FULL=4294967295"),
        (0, "0"),
        (0, "Domain=True;Private=True;Public=False"),  # public profile OFF -> FAIL
        (0, "1"),
        (0, "42"),
        (0, "On"),
    ])
    monkeypatch.setattr(scan, "_powershell", lambda s, timeout=20: next(outputs))
    checks = scan.windows_scan()
    by = {c["name"]: c for c in checks}
    assert by["Microsoft Defender real-time protection"]["status"] == "OK"
    assert by["Windows Firewall"]["status"] == "FAIL"
    assert "Public" in by["Windows Firewall"]["detail"]
    assert by["User Account Control (UAC)"]["status"] == "OK"


def test_windows_scan_defender_disabled_is_fail(monkeypatch):
    outputs = iter([
        (0, "RT=False;AV=True;SIGAGE=9;QUICK=0;FULL=0"),
        (0, "2"),  # past detections -> WARN
        (0, "Domain=True;Private=True;Public=True"),
        (0, "1"),
        (0, "10"),
        (0, "Off"),
    ])
    monkeypatch.setattr(scan, "_powershell", lambda s, timeout=20: next(outputs))
    checks = scan.windows_scan()
    by = {c["name"]: c for c in checks}
    assert by["Microsoft Defender real-time protection"]["status"] == "FAIL"
    assert by["Defender signature age"]["status"] == "WARN"
    assert by["Defender threat history"]["status"] == "WARN"


def test_macos_scan_parses_native_output(monkeypatch):
    data = {
        "socketfilterfw": "Firewall is enabled. (State = 1)",
        "csrutil": "System Integrity Protection status: enabled.",
        "spctl": "assessments enabled",
        "fdesetup": "FileVault is On.",
        "lsof": "COMMAND PID\nsshd 1\nnginx 2",
    }

    def fake_run(cmd, timeout=12):
        for key, val in data.items():
            if any(key in str(part) for part in cmd):
                return (0, val)
        return (127, "")

    monkeypatch.setattr(scan, "_run", fake_run)
    checks = scan.macos_scan()
    by = {c["name"]: c for c in checks}
    assert by["System Integrity Protection (SIP)"]["status"] == "OK"
    assert by["FileVault disk encryption"]["status"] == "OK"
    assert by["Listening TCP ports"]["detail"].startswith("2 ")


def test_macos_scan_flags_disabled(monkeypatch):
    data = {
        "socketfilterfw": "Firewall is disabled. (State = 0)",
        "csrutil": "System Integrity Protection status: disabled.",
        "spctl": "assessments disabled",
        "fdesetup": "FileVault is Off.",
    }
    monkeypatch.setattr(scan, "_run",
                        lambda cmd, timeout=12: next(((0, v) for k, v in data.items()
                                                      if any(k in str(p) for p in cmd)), (127, "")))
    checks = scan.macos_scan()
    by = {c["name"]: c for c in checks}
    assert by["System Integrity Protection (SIP)"]["status"] == "FAIL"
    assert by["Application firewall"]["status"] == "WARN"


def test_run_scan_result_shape(monkeypatch):
    monkeypatch.setattr(scan.platform, "system", lambda: "Windows")
    monkeypatch.setattr(scan, "windows_scan",
                        lambda: [{"name": "x", "status": "OK", "detail": "ok"}])
    out = scan.run_scan()
    assert out["ok"] is True
    assert out["kind"] == "posture_scan"
    assert out["platform"] == "Windows"
    assert out["findings"]["total"] == 1
    assert "malware-signature scanner" in out["note"]
    assert isinstance(out["output"], str) and "[OK]" in out["output"]


def test_run_scan_reports_failures(monkeypatch):
    monkeypatch.setattr(scan.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(scan, "macos_scan",
                        lambda: [{"name": "SIP", "status": "FAIL", "detail": "off"}])
    out = scan.run_scan()
    assert out["ok"] is False
    assert out["findings"]["fail"] == 1

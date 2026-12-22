"""On-demand host security posture scan — cross-platform.

This runs a bounded set of point-in-time checks against the host's security
posture using native OS tools (Microsoft Defender / Windows Firewall / UAC on
Windows; the application firewall / SIP / Gatekeeper / FileVault on macOS; ufw
/ firewalld / sshd config on Linux). Every check is read-only and each shells
out with a hard timeout so a scan can never stall.

It is deliberately honest about what it is: a *posture* check, not a
malware-signature scanner. SYSWATCH integrates with the platform's real
antivirus (e.g. Microsoft Defender) and reports its state; it does not pretend
to be one. Checks that need elevation or that the host does not expose are
reported as INFO/unavailable, never fabricated as passing.
"""
from __future__ import annotations

import platform
import shutil
import subprocess
import time

# Check status values, worst-first for summarising.
_FAIL, _WARN, _OK, _INFO = "FAIL", "WARN", "OK", "INFO"


def _run(cmd, timeout=12):
    """Run a command read-only and bounded. Returns (returncode, combined output)."""
    try:
        p = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
        return p.returncode, ((p.stdout or "") + (p.stderr or "")).strip()
    except FileNotFoundError:
        return 127, ""
    except subprocess.TimeoutExpired:
        return -1, ""
    except OSError as exc:  # pragma: no cover - platform dependent
        return -2, str(exc)


def _check(name, status, detail):
    return {"name": name, "status": status, "detail": detail}


def _powershell(script, timeout=20):
    for exe in ("powershell", "pwsh"):
        if shutil.which(exe):
            return _run([exe, "-NoProfile", "-NonInteractive", "-Command", script], timeout=timeout)
    return 127, ""


# --- Windows -----------------------------------------------------------------

def windows_scan():
    checks = []

    rc, out = _powershell(
        "try{$s=Get-MpComputerStatus;"
        "'RT='+$s.RealTimeProtectionEnabled+';AV='+$s.AntivirusEnabled+"
        "';SIGAGE='+$s.AntivirusSignatureAge+';QUICK='+$s.QuickScanAge+';FULL='+$s.FullScanAge}"
        "catch{'ERR'}")
    if "RT=" in out:
        d = {}
        for kv in out.split(";"):
            if "=" in kv:
                k, v = kv.split("=", 1)
                d[k.strip()] = v.strip()
        rt = d.get("RT", "").lower() == "true"
        checks.append(_check("Microsoft Defender real-time protection",
                             _OK if rt else _FAIL,
                             "enabled" if rt else "DISABLED — turn real-time protection on"))
        try:
            age = int(float(d.get("SIGAGE", "0")))
            checks.append(_check("Defender signature age",
                                 _OK if age <= 3 else _WARN, f"{age} day(s) old"))
        except ValueError:
            pass
        q = d.get("QUICK", "")
        if q not in ("", "4294967295"):
            checks.append(_check("Last Defender quick scan", _INFO, f"{q} day(s) ago"))
    else:
        checks.append(_check("Microsoft Defender", _INFO,
                             "status unavailable (a third-party antivirus may be managing protection)"))

    rc, out = _powershell("try{@(Get-MpThreatDetection).Count}catch{'ERR'}")
    if out.isdigit():
        n = int(out)
        checks.append(_check("Defender threat history", _OK if n == 0 else _WARN,
                             "none recorded" if n == 0 else f"{n} past detection(s) — review in Windows Security"))

    rc, out = _powershell("try{(Get-NetFirewallProfile|ForEach-Object{$_.Name+'='+$_.Enabled}) -join ';'}catch{'ERR'}")
    if "=" in out:
        off = [seg.split("=")[0] for seg in out.split(";") if seg.lower().endswith("=false")]
        checks.append(_check("Windows Firewall", _OK if not off else _FAIL,
                             "all profiles enabled" if not off else "OFF for: " + ", ".join(off)))

    rc, out = _powershell(
        "try{(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System').EnableLUA}catch{'ERR'}")
    if out in ("0", "1"):
        checks.append(_check("User Account Control (UAC)", _OK if out == "1" else _WARN,
                             "enabled" if out == "1" else "disabled — re-enable UAC"))

    rc, out = _powershell("try{@(Get-NetTCPConnection -State Listen).Count}catch{'ERR'}")
    if out.isdigit():
        checks.append(_check("Listening TCP ports", _INFO, f"{out} open — see the Network view"))

    rc, out = _powershell("try{(Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus}catch{'ERR'}")
    if out in ("On", "Off", "1", "0"):
        on = out in ("On", "1")
        checks.append(_check("BitLocker (system drive)", _OK if on else _INFO,
                             "on" if on else "off — consider enabling disk encryption"))
    return checks


# --- macOS -------------------------------------------------------------------

def macos_scan():
    checks = []

    rc, out = _run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
    if out:
        on = "enabled" in out.lower()
        checks.append(_check("Application firewall", _OK if on else _WARN,
                             "enabled" if on else "disabled — turn it on in System Settings"))

    rc, out = _run(["csrutil", "status"])
    if out:
        on = "enabled" in out.lower()
        checks.append(_check("System Integrity Protection (SIP)", _OK if on else _FAIL,
                             "enabled" if on else "DISABLED"))

    rc, out = _run(["spctl", "--status"])
    if out:
        on = "enabled" in out.lower()
        checks.append(_check("Gatekeeper", _OK if on else _WARN,
                             "enabled" if on else "disabled"))

    rc, out = _run(["fdesetup", "status"])
    if out:
        on = "On" in out
        checks.append(_check("FileVault disk encryption", _OK if on else _WARN,
                             "on" if on else "off — consider enabling"))

    rc, out = _run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"])
    if out:
        n = max(0, len(out.splitlines()) - 1)
        checks.append(_check("Listening TCP ports", _INFO, f"{n} open — see the Network view"))
    return checks


# --- Linux (fallback; the shell engine is used when present) -----------------

def linux_scan():
    checks = []
    for tool, name in (("ufw", "ufw"), ("firewall-cmd", "firewalld")):
        if shutil.which(tool):
            if tool == "ufw":
                rc, out = _run(["ufw", "status"])
                on = "active" in out.lower()
            else:
                rc, out = _run(["firewall-cmd", "--state"])
                on = "running" in out.lower()
            checks.append(_check(f"Firewall ({name})", _OK if on else _WARN,
                                 "active" if on else "inactive"))
            break

    rc, out = _run(["ss", "-H", "-tlnp"])
    if rc == 0:
        checks.append(_check("Listening TCP ports", _INFO,
                             f"{len([l for l in out.splitlines() if l.strip()])} open"))

    sshd = "/etc/ssh/sshd_config"
    rc, out = _run(["grep", "-iE", r"^\s*PermitRootLogin", sshd])
    if rc == 0 and out:
        bad = any("yes" in l.lower() for l in out.splitlines())
        checks.append(_check("SSH root login", _WARN if bad else _OK,
                             "PermitRootLogin yes — disable it" if bad else "root login restricted"))
    return checks


def summarize(checks):
    fails = sum(1 for c in checks if c["status"] == _FAIL)
    warns = sum(1 for c in checks if c["status"] == _WARN)
    if not checks:
        summary = "No posture checks were available on this platform"
    elif fails:
        summary = f"{fails} issue(s) need attention" + (f", {warns} to review" if warns else "")
    elif warns:
        summary = f"{warns} item(s) to review — no critical issues"
    else:
        summary = "No issues found — security posture looks healthy"
    return summary, fails, warns


def run_scan():
    system = platform.system()
    t0 = time.time()
    if system == "Windows":
        checks = windows_scan()
    elif system == "Darwin":
        checks = macos_scan()
    else:
        checks = linux_scan()
    summary, fails, warns = summarize(checks)
    lines = [f"[{c['status']}] {c['name']}: {c['detail']}" for c in checks]
    return {
        "ok": fails == 0,
        "kind": "posture_scan",
        "platform": system,
        "summary": summary,
        "checks": checks,
        "findings": {"fail": fails, "warn": warns, "total": len(checks)},
        "duration_ms": int((time.time() - t0) * 1000),
        "output": "\n".join(lines),
        "note": ("Point-in-time posture check using native OS tools; read-only. "
                 "This is not a malware-signature scanner — SYSWATCH reports your "
                 "real antivirus/OS protections rather than replacing them."),
    }


if __name__ == "__main__":  # pragma: no cover
    import json as _json
    print(_json.dumps(run_scan(), indent=2))

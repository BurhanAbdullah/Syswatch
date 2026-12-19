"""Bounded, read-only macOS telemetry primitives for SYSWATCH.

Uses only the Python standard library and tools shipped with macOS
(``sysctl``, ``vm_stat``, ``top``, ``ps``, ``netstat``, ``socketfilterfw``,
``ipconfig``). It never needs elevated privileges, never changes host state,
and never bypasses SIP, TCC or Gatekeeper. Data that macOS only exposes to
privileged or entitled processes (Endpoint Security events, other users'
process arguments, the full unified log) is reported as unavailable rather
than fabricated.
"""
from __future__ import annotations

import os
import platform
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path


def _run(args: list[str], timeout: float = 3.0) -> str:
    try:
        return subprocess.check_output(args, text=True, stderr=subprocess.DEVNULL, timeout=timeout).strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def _sysctl(name: str) -> str:
    return _run(["/usr/sbin/sysctl", "-n", name], timeout=2)


def cpu_percent() -> float:
    # Two samples: the first `top` sample on macOS is an average since boot.
    out = _run(["/usr/bin/top", "-l", "2", "-n", "0", "-s", "1"], timeout=6)
    matches = re.findall(r"CPU usage:\s*([\d.]+)% user,\s*([\d.]+)% sys,\s*([\d.]+)% idle", out)
    if not matches:
        return 0.0
    user, system, idle = map(float, matches[-1])
    return round(max(0.0, min(100.0, 100.0 - idle)), 1)


def memory_percent() -> float:
    try:
        total = int(_sysctl("hw.memsize"))
    except ValueError:
        return 0.0
    out = _run(["/usr/bin/vm_stat"], timeout=2)
    page_match = re.search(r"page size of (\d+) bytes", out)
    if not total or not page_match:
        return 0.0
    page = int(page_match.group(1))
    pages = {k.strip().lower(): int(v.strip().rstrip(".")) for k, v in re.findall(r"^(.+?):\s+(\d+)\.?$", out, re.M)}
    available = (pages.get("pages free", 0) + pages.get("pages inactive", 0) + pages.get("pages speculative", 0)
                 + pages.get("pages purgeable", 0)) * page
    return round(max(0.0, min(100.0, (1 - available / total) * 100)), 1)


def uptime_seconds() -> int:
    match = re.search(r"sec = (\d+)", _sysctl("kern.boottime"))
    return max(0, int(time.time()) - int(match.group(1))) if match else 0


def load_metrics() -> dict:
    try:
        one, five, fifteen = os.getloadavg()
        return {"1m": round(one, 2), "5m": round(five, 2), "15m": round(fifteen, 2)}
    except OSError:
        return {"1m": 0, "5m": 0, "15m": 0}


def ports() -> list[str]:
    lines = _run(["/usr/sbin/netstat", "-an", "-p", "tcp"], timeout=3).splitlines()
    return [line for line in lines if "LISTEN" in line][:100]


def _bsd_endpoint(value: str) -> str | None:
    """'192.168.1.5.443' / 'fe80::1%en0.22' / '*.22' -> 'host:port' for the ss parser."""
    if "." not in value:
        return None
    host, _, port = value.rpartition(".")
    if not port.isdigit():
        return None
    host = host.split("%", 1)[0]
    if host == "*":
        host = "0.0.0.0"  # nosec B104
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def connection_lines() -> str:
    """Render established TCP/UDP sockets in the ss-compatible shape network_intelligence parses."""
    rows = []
    for proto in ("tcp", "udp"):
        for line in _run(["/usr/sbin/netstat", "-an", "-p", proto], timeout=3).splitlines():
            fields = line.split()
            if len(fields) < 5 or not fields[0].startswith(proto):
                continue
            state = fields[5] if len(fields) > 5 else "UNCONN"
            if proto == "tcp" and state != "ESTABLISHED":
                continue
            local, peer = _bsd_endpoint(fields[3]), _bsd_endpoint(fields[4])
            if local and peer:
                rows.append(f"{proto} {state} 0 0 {local} {peer}")
    return "\n".join(rows[:400])


def network_interfaces() -> list[dict]:
    result, seen = [], set()
    for line in _run(["/usr/sbin/netstat", "-ibn"], timeout=3).splitlines()[1:]:
        fields = line.split()
        if len(fields) < 10 or fields[0] in seen or not fields[2].startswith("<Link#"):
            continue
        seen.add(fields[0])
        has_mac = re.fullmatch(r"([0-9a-f]{1,2}:){5}[0-9a-f]{1,2}", fields[3] or "") is not None
        try:
            rx, tx = int(fields[-5 if has_mac else -4]), int(fields[-2 if has_mac else -1])
        except (ValueError, IndexError):
            rx = tx = 0
        flags = _run(["/sbin/ifconfig", fields[0]], timeout=2)
        result.append({"name": fields[0], "state": "up" if "status: active" in flags or "<UP," in flags else "down",
                       "mac": fields[3] if has_mac else "", "rx_bytes": rx, "tx_bytes": tx, "wireless": False})
    return result[:64]


def wifi_security() -> dict:
    # Since macOS 14 the SSID and security mode require Location Services
    # (TCC) authorization. SYSWATCH does not request or bypass it.
    return {"available": False, "status": "NOT_ASSESSED",
            "detail": "Wi-Fi security requires Location Services authorization on macOS 14+"}


def firewall_health() -> dict:
    out = _run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"], timeout=3)
    if not out:
        return {"backend": "macos-application-firewall", "status": "UNKNOWN", "detail": "state unavailable"}
    enabled = "enabled" in out.lower() and "disabled" not in out.lower()
    return {"backend": "macos-application-firewall", "status": "ACTIVE" if enabled else "INACTIVE", "detail": out[:120]}


def ssh_health() -> dict:
    path = Path("/etc/ssh/sshd_config")
    if not path.exists():
        return {"available": False, "status": "NOT_PRESENT"}
    values = {}
    try:
        for raw in path.read_text(errors="ignore").splitlines():
            line = raw.strip()
            if line and not line.startswith("#"):
                parts = line.split(None, 1)
                if len(parts) == 2:
                    values[parts[0].lower()] = parts[1]
    except OSError:
        return {"available": True, "status": "UNKNOWN"}
    root = values.get("permitrootlogin", "default")
    password = values.get("passwordauthentication", "default")
    risk = root.lower() in ("yes",) and password.lower() == "yes"
    return {"available": True, "status": "REVIEW" if risk else "OK", "permit_root_login": root,
            "password_authentication": password}


def _parse_ps(out: str, limit: int) -> list[dict]:
    """Parse ``ps -axo pid=,ppid=,stat=,user=,lstart=,comm=`` output.

    Every row is read before the limit applies, and the lowest PIDs are kept.
    ``ps`` does not promise an order, so cutting the list first could drop launchd (PID 1).
    """
    rows = []
    for line in out.splitlines():
        parts = line.split(None, 9)
        if len(parts) < 10:
            continue
        pid, ppid, state, user = parts[0], parts[1], parts[2], parts[3]
        lstart, comm = " ".join(parts[4:9]), parts[9]
        try:
            start = time.mktime(time.strptime(lstart, "%a %b %d %H:%M:%S %Y"))
        except ValueError:
            start = 0
        rows.append({"pid": int(pid), "ppid": int(ppid), "state": state[:1], "name": os.path.basename(comm),
                     "exe": comm, "user": user, "start_time": round(start, 3)})
    rows.sort(key=lambda x: x["pid"])
    rows = rows[:limit]
    rows.sort(key=lambda x: (x["ppid"], x["pid"]))
    return rows


def process_lineage(limit: int = 250) -> list[dict]:
    return _parse_ps(_run(["/bin/ps", "-axo", "pid=,ppid=,stat=,user=,lstart=,comm="], timeout=3), limit)


def filesystem_roots() -> tuple[str, ...]:
    return ("/private/tmp", "/private/var/tmp")


def metrics() -> dict:
    usage = shutil.disk_usage("/")
    return {
        "cpu": cpu_percent(), "memory": memory_percent(),
        "disk": round(usage.used / usage.total * 100, 1) if usage.total else 0.0,
        "disk_free_gb": round(usage.free / 1024 ** 3, 2),
        "processes": len(process_lineage(5000)), "ports": ports(), "hostname": socket.gethostname(),
        "platform": f"Darwin {platform.mac_ver()[0] or platform.release()}", "kernel": platform.release(),
        "uptime_seconds": uptime_seconds(), "load": load_metrics(), "interfaces": network_interfaces(),
        "wifi": wifi_security(), "firewall": firewall_health(), "ssh": ssh_health(), "timestamp": int(time.time()),
    }

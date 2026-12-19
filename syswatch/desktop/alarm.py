"""Threat alarm for the SYSWATCH window.

The window runs in the user's session, so it can show an OS notification. Each new
high-confidence chain produces one alert that says what happened (what), where it is
(the process ID and port from its signals), and the IP address, but only when a signal
actually contains a valid IP. SYSWATCH does not invent an IP.

The alarm only runs while the window is open. It does not run when no one is logged in.
"""
from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import sys
import threading
from typing import Callable, Iterable

MIN_CONFIDENCE = 0.65  # HIGH and above, as in the dashboard's threat level
_IP_RE = re.compile(r"(?<![\w.:])([0-9a-fA-F:.]{7,45})(?![\w.:])")


def find_ip(text: str) -> str | None:
    """First valid IPv4 or IPv6 address in ``text``, or None."""
    for candidate in _IP_RE.findall(text or ""):
        variants = [candidate.strip("[]")]
        if candidate.count(":") == 1 and "." in candidate:  # IPv4 with a port, e.g. 10.0.0.1:443
            variants.append(candidate.split(":", 1)[0])
        for value in variants:
            try:
                return str(ipaddress.ip_address(value))
            except ValueError:
                continue
    return None


def describe_chain(chain: dict) -> dict:
    """Turn one engine chain into the alert text the operator sees."""
    signals = chain.get("signals") or []
    where = []
    ip = None
    for s in signals:
        if s.get("pid"):
            where.append(f"process {s['pid']}")
        if s.get("port"):
            where.append(f"port {s['port']}")
        ip = ip or find_ip(s.get("detail", ""))
    where = list(dict.fromkeys(where))  # keep order, drop duplicates
    return {
        "title": f"SYSWATCH alert: {chain.get('name', 'threat')}",
        "what": f"{chain.get('name', 'threat')} at stage {chain.get('stage', 'unknown')}. {chain.get('tactic', '')}".strip(),
        "where": ", ".join(where) if where else "not identified",
        "ip": ip or "not identified",
        "confidence": float(chain.get("confidence", 0)),
    }


def alarm_key(chain: dict) -> str:
    return f"{chain.get('name')}@{round(float(chain.get('last_seen', 0)), 1)}"


def new_alarms(chains: Iterable[dict], seen: set, min_confidence: float = MIN_CONFIDENCE) -> list[dict]:
    """Alerts for chains at or above the threshold that have not been announced yet."""
    out = []
    for chain in chains:
        if float(chain.get("confidence", 0)) < min_confidence:
            continue
        key = alarm_key(chain)
        if key in seen:
            continue
        seen.add(key)
        out.append(describe_chain(chain))
    return out


def notify_command(platform: str, title: str, body: str) -> list[str] | None:
    """Argument vector for the OS notification, or None if this platform has none here.

    Text is passed as arguments or environment values, never spliced into a script.
    """
    if platform == "win32":
        script = (
            "Add-Type -AssemblyName System.Windows.Forms;"
            "$n = New-Object System.Windows.Forms.NotifyIcon;"
            "$n.Icon = [System.Drawing.SystemIcons]::Warning;"
            "$n.Visible = $true;"
            "$n.ShowBalloonTip(15000, $env:SYSWATCH_ALERT_TITLE, $env:SYSWATCH_ALERT_BODY, 'Warning');"
            "Start-Sleep -Seconds 16; $n.Dispose()"
        )
        return ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script]
    if platform == "darwin":
        script = ("on run argv\n"
                  "display notification (item 2 of argv) with title (item 1 of argv) sound name \"Basso\"\n"
                  "end run")
        return ["/usr/bin/osascript", "-e", script, "--", title, body]
    return None


def notify(title: str, body: str, platform: str | None = None, runner: Callable = subprocess.run) -> bool:
    """Show an OS notification. Returns False when none is available. Never raises."""
    plat = platform or sys.platform
    cmd = notify_command(plat, title, body)
    if cmd is None:
        return False
    env = None
    if plat == "win32":
        env = dict(os.environ, SYSWATCH_ALERT_TITLE=title, SYSWATCH_ALERT_BODY=body)
    try:
        runner(cmd, env=env, timeout=10, check=False, capture_output=True)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def run_alarm_loop(fetch_chains: Callable[[], list], stop: threading.Event, interval: float = 5.0,
                   notifier: Callable[[str, str], bool] | None = None) -> None:
    """Poll for chains and raise an alarm for each new one until ``stop`` is set."""
    send = notifier or notify
    seen: set = set()
    while not stop.is_set():
        try:
            for alert in new_alarms(fetch_chains(), seen):
                body = f"What: {alert['what']}\nWhere: {alert['where']}\nIP: {alert['ip']}"
                send(alert["title"], body)
        except Exception:  # a failed poll must not stop the watchman
            pass
        stop.wait(interval)

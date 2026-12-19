"""Open the SYSWATCH dashboard in its own window.

The loopback dashboard server runs in a background thread. Once it answers its health
check, a native window loads it. Closing the window stops the server.
"""
from __future__ import annotations

import http.client
import json
import threading
import time
import urllib.parse
from typing import Callable

from syswatch.desktop import alarm

TITLE = "SYSWATCH"
WIDTH = 1280
HEIGHT = 860


class DesktopUnavailable(RuntimeError):
    """The native window library or its web engine is not available on this system."""


def dashboard_url(host: str, port: int) -> str:
    if host not in ("127.0.0.1", "localhost"):
        raise ValueError("the window may only open a loopback dashboard")
    return f"http://{host}:{int(port)}/"


def wait_until_ready(url: str, timeout: float = 10.0, interval: float = 0.2,
                     opener: Callable[[str], int] | None = None) -> bool:
    """Poll the dashboard until it answers with HTTP 200 or the timeout passes."""

    def _status(target: str) -> int:
        # Loopback only: dashboard_url() refuses any other host.
        parts = urllib.parse.urlsplit(target)
        conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=2)
        try:
            conn.request("GET", parts.path or "/")
            return conn.getresponse().status
        finally:
            conn.close()

    check = opener or _status
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if check(url) == 200:
                return True
        except OSError:
            pass
        time.sleep(interval)
    return False


def fetch_chains(url: str, token: str | None = None) -> list:
    """Active threat chains from the loopback agent summary. Empty list on any failure."""
    parts = urllib.parse.urlsplit(url)
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=3)
    try:
        conn.request("GET", "/api/agent", headers=headers)
        resp = conn.getresponse()
        if resp.status != 200:
            return []
        return list(json.loads(resp.read()).get("chains", []))
    except (OSError, ValueError):
        return []
    finally:
        conn.close()


def open_window(url: str, title: str = TITLE, width: int = WIDTH, height: int = HEIGHT) -> None:
    """Show the dashboard in a native window and block until the user closes it."""
    try:
        import webview  # pywebview: WebView2 on Windows, WKWebView on macOS
    except ImportError as exc:
        raise DesktopUnavailable(f"window library not installed: {exc}") from exc
    webview.create_window(title, url, width=width, height=height, min_size=(900, 600))
    try:
        webview.start()
    except Exception as exc:  # e.g. WebView2 runtime missing on Windows
        raise DesktopUnavailable(f"web engine could not start: {exc}") from exc


def _start_alarm(url: str, token: str | None) -> threading.Event:
    stop = threading.Event()
    threading.Thread(target=alarm.run_alarm_loop,
                     args=(lambda: fetch_chains(url, token), stop), name="syswatch-alarm", daemon=True).start()
    return stop


def run_window(server, host: str, port: int, on_error: Callable[[str], None] = print,
               token: str | None = None) -> int:
    """Open the window on the dashboard, starting the server if needed.

    ``server`` is a dashboard HTTP server already bound to host:port. Pass None when the
    background service already serves the dashboard: the window then only attaches to it,
    and closing the window does not stop the service. Returns 0 on a normal close, 1 otherwise.
    """
    url = dashboard_url(host, port)
    if server is None:
        try:
            if not wait_until_ready(url, timeout=3.0):
                on_error("SYSWATCH dashboard is not answering. Check that the SYSWATCH service is running.")
                return 1
            stop = _start_alarm(url, token)
            try:
                open_window(url)
            finally:
                stop.set()
            return 0
        except DesktopUnavailable as exc:
            on_error(f"SYSWATCH could not open its window: {exc}")
            return 1
    thread = threading.Thread(target=server.serve_forever, name="syswatch-dashboard", daemon=True)
    thread.start()
    try:
        if not wait_until_ready(url):
            on_error("SYSWATCH dashboard did not start in time. See the service log.")
            return 1
        stop = _start_alarm(url, token)
        try:
            open_window(url)
        finally:
            stop.set()
        return 0
    except DesktopUnavailable as exc:
        on_error(f"SYSWATCH could not open its window: {exc}")
        return 1
    finally:
        server.shutdown()
        server.server_close()

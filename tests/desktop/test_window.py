"""Native window module: logic tests that run on any OS (no display or web engine needed)."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from syswatch.desktop import window  # noqa: E402


class FakeServer:
    def __init__(self):
        self.stopped = False
        self.closed = False

    def serve_forever(self):
        pass

    def shutdown(self):
        self.stopped = True

    def server_close(self):
        self.closed = True


def test_dashboard_url_is_loopback_only():
    assert window.dashboard_url("127.0.0.1", 8080) == "http://127.0.0.1:8080/"
    with pytest.raises(ValueError):
        window.dashboard_url("0.0.0.0", 8080)
    with pytest.raises(ValueError):
        window.dashboard_url("192.168.1.5", 8080)


def test_wait_until_ready_retries_then_succeeds():
    answers = iter([OSError("refused"), 503, 200])
    def opener(_url):
        value = next(answers)
        if isinstance(value, Exception):
            raise value
        return value
    assert window.wait_until_ready("http://127.0.0.1:8080/", timeout=5, interval=0, opener=opener)


def test_wait_until_ready_times_out():
    def opener(_url):
        raise OSError("refused")
    assert window.wait_until_ready("http://127.0.0.1:8080/", timeout=0.05, interval=0, opener=opener) is False


def test_open_window_reports_missing_library(monkeypatch):
    monkeypatch.setitem(sys.modules, "webview", None)  # makes "import webview" fail
    with pytest.raises(window.DesktopUnavailable):
        window.open_window("http://127.0.0.1:8080/")


def test_run_window_stops_server_when_not_ready(monkeypatch):
    server = FakeServer()
    messages = []
    monkeypatch.setattr(window, "wait_until_ready", lambda url, **k: False)
    assert window.run_window(server, "127.0.0.1", 8080, on_error=messages.append) == 1
    assert server.stopped and server.closed
    assert messages and "did not start" in messages[0]


def test_run_window_stops_server_when_window_cannot_open(monkeypatch):
    server = FakeServer()
    messages = []
    monkeypatch.setattr(window, "wait_until_ready", lambda url, **k: True)
    def no_engine(*_a, **_k):
        raise window.DesktopUnavailable("no WebView2 runtime")
    monkeypatch.setattr(window, "open_window", no_engine)
    assert window.run_window(server, "127.0.0.1", 8080, on_error=messages.append) == 1
    assert server.stopped and server.closed
    assert "no WebView2 runtime" in messages[0]


def test_run_window_attaches_when_service_already_serves(monkeypatch):
    opened = []
    monkeypatch.setattr(window, "wait_until_ready", lambda url, **k: True)
    monkeypatch.setattr(window, "open_window", lambda url, **k: opened.append(url))
    assert window.run_window(None, "127.0.0.1", 8080) == 0
    assert opened == ["http://127.0.0.1:8080/"]


def test_run_window_attach_reports_missing_service(monkeypatch):
    messages = []
    monkeypatch.setattr(window, "wait_until_ready", lambda url, **k: False)
    assert window.run_window(None, "127.0.0.1", 8080, on_error=messages.append) == 1
    assert "not answering" in messages[0]

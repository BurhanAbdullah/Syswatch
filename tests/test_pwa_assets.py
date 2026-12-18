"""The dashboard is an installable PWA: the server must serve the manifest, service
worker and icons, and index.html must reference them. Regression guard for mobile install."""
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def server(tmp_path):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = dict(os.environ, SYSWATCH_STATE_DIR=str(tmp_path), SYSWATCH_PORT=str(port))
    proc = subprocess.Popen([sys.executable, str(ROOT / "syswatch" / "api" / "server.py")], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            urllib.request.urlopen(base + "/api/health", timeout=2).read()
            break
        except OSError:
            time.sleep(0.1)
    else:
        proc.kill()
        raise RuntimeError("server did not start")
    yield base
    proc.terminate()
    proc.wait(10)


@pytest.mark.parametrize("path,ctype", [
    ("/manifest.webmanifest", "application/manifest+json"),
    ("/sw.js", "text/javascript"),
    ("/icon-192.png", "image/png"),
    ("/icon-512.png", "image/png"),
    ("/icon-maskable-512.png", "image/png"),
    ("/apple-touch-icon.png", "image/png"),
])
def test_pwa_asset_served(server, path, ctype):
    r = urllib.request.urlopen(server + path, timeout=5)
    assert r.status == 200
    assert ctype in r.headers.get("Content-Type", "")
    assert len(r.read()) > 0


def test_manifest_declares_installable_icons():
    import json
    m = json.loads((ROOT / "web" / "manifest.webmanifest").read_text())
    assert m["display"] == "standalone" and m["start_url"] == "/"
    sizes = {i["sizes"] for i in m["icons"]}
    assert "192x192" in sizes and "512x512" in sizes
    assert any(i.get("purpose") == "maskable" for i in m["icons"])


def test_index_registers_pwa():
    html = (ROOT / "web" / "index.html").read_text()
    app = (ROOT / "web" / "app.js").read_text()
    assert 'rel="manifest"' in html
    assert "serviceWorker.register('/sw.js')" in app
    assert 'name="theme-color"' in html and 'apple-touch-icon' in html


def test_service_worker_never_caches_live_api():
    sw = (ROOT / "web" / "sw.js").read_text()
    assert "/api/" in sw and "never cache" in sw.lower()

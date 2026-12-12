"""Opt-in API bearer-token authentication (SYSWATCH_API_TOKEN_FILE)."""
import json
import os
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "syswatch" / "api"))
import server  # noqa: E402

TOKEN = "t" * 40
posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")


@pytest.fixture
def running(tmp_path, monkeypatch):
    token_file = tmp_path / "api.token"
    token_file.write_text(TOKEN + "\n")
    os.chmod(token_file, 0o600)
    monkeypatch.setenv("SYSWATCH_API_TOKEN_FILE", str(token_file))
    server._api_token_cache.clear()
    monkeypatch.setattr(server, "metrics", lambda: {"cpu": 1})
    monkeypatch.setattr(server.Handler, "log_message", lambda *a: None)
    httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}", token_file
    httpd.shutdown()
    server._api_token_cache.clear()


def call(url, token=None, method="GET", scheme="Bearer"):
    req = urllib.request.Request(url, method=method, data=b"" if method == "POST" else None)
    if token is not None:
        req.add_header("Authorization", f"{scheme} {token}")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def test_api_requires_token_when_configured(running):
    base, _ = running
    assert call(base + "/api/metrics")[0] == 401
    assert call(base + "/api/metrics", "wrong" * 8)[0] == 401
    assert call(base + "/api/metrics", TOKEN, scheme="Basic")[0] == 401
    status, body = call(base + "/api/metrics", TOKEN)
    assert status == 200 and json.loads(body) == {"cpu": 1}
    assert call(base + "/api/metrics", TOKEN, scheme="bearer")[0] == 200
    assert call(base + "/api/scan", method="POST")[0] == 401


def test_health_and_dashboard_page_stay_public(running):
    base, _ = running
    assert call(base + "/api/health")[0] == 200
    assert call(base + "/")[0] == 200


def test_auth_off_by_default(monkeypatch, tmp_path):
    monkeypatch.delenv("SYSWATCH_API_TOKEN_FILE", raising=False)
    assert server.api_token() is None


@posix_only
@pytest.mark.parametrize("mode", [0o644, 0o666, 0o620])
def test_unsafe_token_file_permissions_refused(tmp_path, mode):
    f = tmp_path / "t"
    f.write_text(TOKEN)
    os.chmod(f, mode)
    with pytest.raises(ValueError):
        server.load_api_token(f)


@pytest.mark.parametrize("content", ["short", "", "a" * 31, "has space " + "a" * 40])
def test_weak_tokens_refused(tmp_path, content):
    f = tmp_path / "t"
    f.write_text(content)
    os.chmod(f, 0o600)
    with pytest.raises(ValueError):
        server.load_api_token(f)


def test_broken_token_config_fails_closed(running, monkeypatch, tmp_path):
    base, _ = running
    monkeypatch.setenv("SYSWATCH_API_TOKEN_FILE", str(tmp_path / "missing"))
    server._api_token_cache.clear()
    assert call(base + "/api/metrics", TOKEN)[0] == 401


def test_service_refuses_to_start_with_broken_token_file(tmp_path):
    env = dict(os.environ, SYSWATCH_API_TOKEN_FILE=str(tmp_path / "missing"), SYSWATCH_PORT="18091",
               SYSWATCH_STATE_DIR=str(tmp_path))
    proc = subprocess.run([sys.executable, str(ROOT / "syswatch" / "api" / "server.py")], env=env,
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode != 0 and "SYSWATCH_API_TOKEN_FILE is unusable" in proc.stdout + proc.stderr


@pytest.mark.skipif(os.name == "nt", reason="bash launcher")
def test_token_create_command(tmp_path):
    out = tmp_path / "api.token"
    proc = subprocess.run(["bash", str(ROOT / "bin" / "syswatch"), "token", "create", str(out)], capture_output=True,
                          text=True, timeout=60, env=dict(os.environ, SYSWATCH_ROOT=str(ROOT)))
    assert proc.returncode == 0, proc.stderr
    token = out.read_text().strip()
    assert len(token) >= 40 and token not in proc.stdout
    assert out.stat().st_mode & 0o777 == 0o600
    assert server.load_api_token(out) == token
    again = subprocess.run(["bash", str(ROOT / "bin" / "syswatch"), "token", "create", str(out)], capture_output=True,
                           text=True, timeout=60, env=dict(os.environ, SYSWATCH_ROOT=str(ROOT)))
    assert again.returncode == 1


def test_dashboard_sends_bearer_token_on_every_api_call():
    html = (ROOT / "web" / "index.html").read_text()
    assert "async function api(" in html and "Authorization='Bearer '+t" in html
    assert "fetch('/api/" not in html

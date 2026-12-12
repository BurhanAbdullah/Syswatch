"""Dashboard rendering in real browser engines (Chromium, Firefox, WebKit) at three viewport sizes.

Runs only where Playwright and its browsers are installed (CI job `dashboard-browsers`).
Screenshots are written to $SYSWATCH_SCREENSHOT_DIR when set.
"""
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

playwright = pytest.importorskip("playwright.sync_api", reason="Playwright not installed")
ROOT = Path(__file__).resolve().parents[2]
VIEWPORTS = {"desktop": (1440, 900), "tablet": (768, 1024), "phone": (390, 844)}
BROWSERS = ("chromium", "firefox", "webkit")
TOKEN = "browser-test-token-" + "x" * 24  # secret-scan: allow (test-only value)


def _start(tmp_path, token_file=None):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = dict(os.environ, SYSWATCH_STATE_DIR=str(tmp_path / "state"), SYSWATCH_PORT=str(port))
    if token_file:
        env["SYSWATCH_API_TOKEN_FILE"] = str(token_file)
    proc = subprocess.Popen([sys.executable, str(ROOT / "syswatch" / "api" / "server.py")], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            urllib.request.urlopen(base + "/api/health", timeout=1).read()
            return proc, base
        except OSError:
            time.sleep(0.1)
    proc.kill()
    raise RuntimeError("server did not start")


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("dash")
    proc, base = _start(tmp)
    subprocess.run([sys.executable, "-c",
                    "import sys; sys.path.insert(0, sys.argv[1]); from causal_engine import Engine; "
                    "e = Engine(sys.argv[2]); e.ingest('new_port', 'Port 2222 opened <b>x</b>'); "
                    "e.ingest('reverse_shell', 'shell'); e.ingest('outbound_c2', 'peer=' + 'a' * 160)",
                    str(ROOT / "syswatch" / "agent"), str(tmp / "state" / "agent_state.json")], check=True)
    yield base
    proc.terminate()
    proc.wait(10)


def _launch(pw, engine):
    browser_type = getattr(pw, engine)
    if not Path(browser_type.executable_path).exists():
        if os.environ.get("SYSWATCH_REQUIRE_ALL_BROWSERS") == "1":
            pytest.fail(f"{engine} is not installed")
        pytest.skip(f"{engine} browser not installed here")
    return browser_type.launch()


@pytest.fixture(scope="module")
def pw():
    with playwright.sync_playwright() as p:
        yield p


@pytest.mark.parametrize("viewport", VIEWPORTS)
@pytest.mark.parametrize("engine", BROWSERS)
def test_dashboard_renders(pw, server, engine, viewport):
    browser = _launch(pw, engine)
    try:
        width, height = VIEWPORTS[viewport]
        page = browser.new_page(viewport={"width": width, "height": height})
        errors = []
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
        page.goto(server + "/", wait_until="load")
        assert page.title().startswith("SYSWATCH")
        # Locator waits (no eval), so the page's strict CSP stays fully in force.
        playwright.expect(page.locator("#hostname")).not_to_have_text("Discovering host…", timeout=15000)
        playwright.expect(page.locator("#platform")).not_to_have_text("—", timeout=15000)
        playwright.expect(page.locator("#chains")).to_contain_text("Reverse Shell", timeout=15000)
        for element in ("hostname", "cpu", "mem", "disk", "score", "chains", "events", "scan"):
            assert page.locator(f"#{element}").count() == 1, element
        assert page.locator("#hostname").is_visible() and page.locator("#score").is_visible()
        assert "Reverse Shell" in page.locator("#chains").inner_text()
        # Untrusted event detail is rendered as text, never as markup.
        assert page.locator("#events b").count() == 0
        overflow = page.evaluate("document.documentElement.scrollWidth - window.innerWidth")
        culprits = page.evaluate(
            "() => [...document.querySelectorAll('body *')].filter(e => e.getBoundingClientRect().right > "
            "window.innerWidth + 1).slice(0, 5).map(e => e.tagName + '#' + e.id + '.' + e.className)")
        assert overflow <= 1, f"horizontal overflow of {overflow}px at {viewport}: {culprits}"
        assert not errors, errors
        shots = os.environ.get("SYSWATCH_SCREENSHOT_DIR")
        if shots:
            Path(shots).mkdir(parents=True, exist_ok=True)
            page.screenshot(path=str(Path(shots) / f"dashboard-{engine}-{viewport}.png"), full_page=True)
    finally:
        browser.close()


@pytest.mark.parametrize("engine", BROWSERS)
def test_dashboard_token_prompt(pw, tmp_path, engine):
    _launch(pw, engine).close()
    token_file = tmp_path / "api.token"
    token_file.write_text(TOKEN)
    os.chmod(token_file, 0o600)
    proc, base = _start(tmp_path, token_file)
    browser = _launch(pw, engine)
    try:
        page = browser.new_page()
        prompts = []
        page.on("dialog", lambda d: (prompts.append(d.message), d.accept(TOKEN)))
        page.goto(base + "/")
        playwright.expect(page.locator("#platform")).not_to_have_text("—", timeout=15000)
        page.wait_for_timeout(500)
        assert prompts and "token" in prompts[0].lower()
        assert page.evaluate("sessionStorage.getItem('syswatch_token')") == TOKEN
    finally:
        browser.close()
        proc.terminate()
        proc.wait(10)

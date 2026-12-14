"""Regression tests for the local security scan.

Two defects are covered:
1. The launcher looked for the engine at <repo>/core/engine.sh instead of
   <repo>/syswatch/core/engine.sh, so every scan reported
   "Security engine not found".
2. The engine ran every module including the continuous live dashboard,
   which loops forever, so the scan never returned.
"""
import io
import json
import shutil
import sys
from contextlib import redirect_stdout
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "syswatch" / "api"))
import cli  # type: ignore  # noqa: E402


def test_engine_path_resolves_to_the_real_engine():
    engine = cli.ROOT / "syswatch" / "core" / "engine.sh"
    assert engine.is_file(), "scan engine must exist at syswatch/core/engine.sh"
    # The old, wrong location must not be what anyone relies on.
    assert not (cli.ROOT / "core" / "engine.sh").exists()


def test_engine_excludes_live_dashboard_and_bounds_each_step():
    src = (REPO / "syswatch" / "core" / "engine.sh").read_text(encoding="utf-8")
    assert "live_dashboard.sh" in src and "continue" in src, \
        "engine must skip the continuous live dashboard"
    assert "run_step" in src and "timeout" in src, \
        "engine must cap each step with a timeout so it cannot hang"
    assert "bash agents/" not in src, \
        "engine must call agents by absolute path, not a cwd-relative one"


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_scan_runs_and_completes(monkeypatch):
    # Keep the test fast: cap every step hard. The scan must still finish
    # and report success.
    monkeypatch.setenv("SYSWATCH_MODULE_TIMEOUT", "1")
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = cli.run_scan()
    payload = json.loads(buf.getvalue())
    assert rc == 0
    assert payload["ok"] is True
    assert payload.get("exit_code") == 0
    assert "SYSWATCH scan complete" in (payload.get("output") or "")


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))

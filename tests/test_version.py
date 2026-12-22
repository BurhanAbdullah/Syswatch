"""app_version() resolution for the /api/version endpoint."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from syswatch.api import server  # noqa: E402


def test_version_from_explicit_file(tmp_path, monkeypatch):
    f = tmp_path / "VERSION"
    f.write_text("0.9.4 (commit abc123, Windows x64)", encoding="utf-8")
    monkeypatch.setenv("SYSWATCH_VERSION_FILE", str(f))
    assert server.app_version().startswith("0.9.4")


def test_version_env_fallback(tmp_path, monkeypatch):
    monkeypatch.setenv("SYSWATCH_VERSION_FILE", str(tmp_path / "missing"))
    monkeypatch.setenv("SYSWATCH_VERSION", "1.2.3")
    monkeypatch.setattr(server, "ROOT", tmp_path)  # no VERSION here
    assert server.app_version() == "1.2.3"


def test_version_development_default(tmp_path, monkeypatch):
    monkeypatch.setenv("SYSWATCH_VERSION_FILE", str(tmp_path / "missing"))
    monkeypatch.delenv("SYSWATCH_VERSION", raising=False)
    monkeypatch.setattr(server, "ROOT", tmp_path)
    assert server.app_version() == "development build"

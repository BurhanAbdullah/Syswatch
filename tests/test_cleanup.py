"""Tests for the temp-file cleanup module (preview + confirmation-gated delete)."""
import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "syswatch"))
import cleanup  # noqa: E402


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    """Point the cleanup module at an isolated fake temp root."""
    root = tmp_path / "temproot"
    root.mkdir()
    monkeypatch.setattr(cleanup, "_temp_roots", lambda: [("Sandbox", root.resolve())])
    return root


def _old_file(path, age_seconds):
    path.write_bytes(b"x" * 100)
    old = time.time() - age_seconds
    os.utime(path, (old, old))


def test_scan_is_read_only_and_counts_old_files(sandbox):
    _old_file(sandbox / "stale.tmp", 7200)          # 2h old -> reclaimable
    (sandbox / "fresh.tmp").write_bytes(b"y" * 50)   # brand new -> skipped

    res = cleanup.scan()

    assert res["ok"] is True
    assert res["total_files"] == 1
    assert res["total_bytes"] == 100
    assert res["skipped_recent"] == 1
    # read-only: nothing deleted
    assert (sandbox / "stale.tmp").exists()
    assert (sandbox / "fresh.tmp").exists()


def test_clean_refuses_without_confirmation(sandbox):
    _old_file(sandbox / "stale.tmp", 7200)

    res = cleanup.clean(confirm=False)

    assert res["ok"] is False
    assert res["error"] == "confirmation required"
    assert (sandbox / "stale.tmp").exists()  # untouched


def test_clean_deletes_old_keeps_recent(sandbox):
    _old_file(sandbox / "stale.tmp", 7200)
    (sandbox / "fresh.tmp").write_bytes(b"y" * 50)

    res = cleanup.clean(confirm=True)

    assert res["ok"] is True
    assert res["deleted_files"] == 1
    assert res["freed_bytes"] == 100
    assert not (sandbox / "stale.tmp").exists()
    assert (sandbox / "fresh.tmp").exists()      # recent file preserved


def test_symlink_is_never_followed_or_deleted(sandbox, tmp_path):
    outside = tmp_path / "precious.txt"
    outside.write_text("do not touch")
    link = sandbox / "escape.tmp"
    try:
        os.symlink(outside, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not supported on this platform/user")
    old = time.time() - 7200
    os.utime(link, (old, old), follow_symlinks=False)

    cleanup.clean(confirm=True)

    assert outside.exists() and outside.read_text() == "do not touch"

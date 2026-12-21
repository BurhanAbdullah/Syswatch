from pathlib import Path

UNITS = Path(__file__).resolve().parents[1] / "packaging" / "linux"


def test_webscan_service_is_oneshot_and_read_only_on_logs():
    text = (UNITS / "syswatch-webscan.service").read_text(encoding="utf-8")
    assert "Type=oneshot" in text
    assert "web_scan_cli.py" in text
    assert "SupplementaryGroups=adm" in text
    assert "SYSWATCH_STATE_DIR=/var/lib/syswatch" in text
    assert "NoNewPrivileges=yes" in text
    assert "ProtectSystem=strict" in text
    # The scan reads logs; it must not be able to write them.
    assert "ReadOnlyPaths=/var/log/nginx" in text


def test_webscan_timer_runs_every_minute_and_is_installed_by_timers_target():
    text = (UNITS / "syswatch-webscan.timer").read_text(encoding="utf-8")
    assert "OnUnitActiveSec=60s" in text
    assert "WantedBy=timers.target" in text


def test_webfiles_service_runs_file_check_and_timer_every_five_minutes():
    svc = (UNITS / "syswatch-webfiles.service").read_text(encoding="utf-8")
    assert "web_scan_cli.py files" in svc and "Type=oneshot" in svc
    assert "NoNewPrivileges=yes" in svc
    tmr = (UNITS / "syswatch-webfiles.timer").read_text(encoding="utf-8")
    assert "OnUnitActiveSec=5min" in tmr and "WantedBy=timers.target" in tmr

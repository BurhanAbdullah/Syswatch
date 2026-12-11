import json
import os
import stat
from pathlib import Path

from syswatch.api.doctor import _api_status, _write_json_atomic, collect_diagnostics


def test_doctor_is_read_only_and_reports_missing_state(tmp_path):
    root = tmp_path / "app"
    (root / "syswatch" / "agents").mkdir(parents=True)
    (root / "syswatch" / "agents" / "collector.py").write_text("# collector\n", encoding="utf-8")
    state = tmp_path / "state-that-must-not-be-created"

    report = collect_diagnostics(root=root, state_dir=state)

    assert report["read_only"] is True
    assert report["checks"]["application_root"]["status"] == "healthy"
    assert report["checks"]["state_directory"]["status"] == "not_initialized"
    assert not state.exists()
    assert report["checks"]["collectors"]["status"] == "healthy"
    assert report["schema_version"] == 1


def test_doctor_reports_invalid_state_path(tmp_path):
    root = tmp_path / "app"
    root.mkdir()
    state = tmp_path / "state-file"
    state.write_text("not a directory", encoding="utf-8")

    report = collect_diagnostics(root=root, state_dir=state)

    assert report["checks"]["state_directory"]["status"] == "invalid"
    assert "state_directory" in report["critical_failures"]
    assert report["overall"] == "critical"


def test_doctor_json_report_is_atomic_and_private(tmp_path):
    destination = tmp_path / "reports" / "doctor.json"
    report = collect_diagnostics(root=tmp_path, state_dir=tmp_path / "state")

    _write_json_atomic(destination, report)

    loaded = json.loads(destination.read_text(encoding="utf-8"))
    assert loaded["diagnostic"] == "doctor"
    assert loaded["read_only"] is True
    if os.name == "posix":
        assert stat.S_IMODE(destination.stat().st_mode) == 0o600


def test_doctor_does_not_claim_config_or_detection_validation(tmp_path):
    report = collect_diagnostics(root=tmp_path, state_dir=tmp_path / "state")
    limitations = " ".join(report["limitations"]).lower()
    assert "configuration schema validation" in limitations
    assert "do not prove" in limitations



def test_doctor_rejects_non_loopback_health_probe_without_network_access():
    result = _api_status("https://example.com/api/health")
    assert result["status"] == "rejected"
    assert "localhost/loopback" in result["details"]


def test_doctor_marks_configuration_schema_as_not_assessed(tmp_path):
    (tmp_path / "syswatch" / "agents").mkdir(parents=True)
    report = collect_diagnostics(root=tmp_path, state_dir=tmp_path / "state")
    assert report["checks"]["configuration_schema"]["status"] == "not_assessed"
    assert report["overall"] == "degraded"

def test_doctor_rejects_hostname_to_avoid_resolver_and_proxy_routing():
    result = _api_status("http://localhost:8080/api/health")
    assert result["status"] == "rejected"
    assert "numeric loopback" in result["details"]
\n
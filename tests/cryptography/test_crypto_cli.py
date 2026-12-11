"""End-to-end tests of `syswatch crypto` through the real launcher."""
import json
import os
import subprocess
import sys

import pytest

from conftest import ROOT

LAUNCHER = ROOT / "bin" / "syswatch"
pytestmark = pytest.mark.skipif(sys.platform.startswith("win"), reason="bash launcher")


def run(tmp_path, *args, check=True, extra_env=None):
    env = dict(os.environ, SYSWATCH_ROOT=str(ROOT), SYSWATCH_KEY_DIR=str(tmp_path / "keys"),
               SYSWATCH_KEY_BACKEND="file", **(extra_env or {}))
    proc = subprocess.run(["bash", str(LAUNCHER), "crypto", *map(str, args)], env=env, capture_output=True,
                          text=True, timeout=120)
    if check:
        assert proc.returncode == 0, proc.stdout + proc.stderr
    return proc


def test_full_operator_workflow(tmp_path):
    status = json.loads(run(tmp_path, "status").stdout)
    assert status["provider"]["post_quantum_ready"] is True
    assert status["provider"]["fips_validated"] is False
    run(tmp_path, "keys", "create")
    assert run(tmp_path, "keys", "create", check=False).returncode == 2
    assert json.loads(run(tmp_path, "selftest").stdout)["ok"] is True

    report = tmp_path / "doctor.json"
    report.write_text('{"diagnostic": "doctor", "host": "secret-host"}')
    run(tmp_path, "encrypt", report, tmp_path / "doctor.json.swe")
    assert b"secret-host" not in (tmp_path / "doctor.json.swe").read_bytes()
    run(tmp_path, "keys", "rotate")
    run(tmp_path, "decrypt", tmp_path / "doctor.json.swe", tmp_path / "out.json")
    assert (tmp_path / "out.json").read_text() == report.read_text()
    assert run(tmp_path, "decrypt", tmp_path / "doctor.json.swe", tmp_path / "out.json", check=False).returncode == 1

    pw = tmp_path / "pw"
    pw.write_text("a long backup passphrase\n")
    os.chmod(pw, 0o600)
    run(tmp_path, "backup", "export", tmp_path / "keys.bak", extra_env={"SYSWATCH_BACKUP_PASSWORD_FILE": str(pw)})
    keys = json.loads(run(tmp_path, "keys", "list").stdout)
    assert len(keys) == 2 and sum(k["status"] == "active" for k in keys) == 1
    assert "material" not in json.dumps(keys)

    run(tmp_path, "identity", "create")
    run(tmp_path, "identity", "export-public", tmp_path / "me.pub.json")
    bundle = json.loads((tmp_path / "me.pub.json").read_text())
    assert bundle["kem"]["algorithm"] == "X-Wing" and bundle["signature"]["algorithm"] == "Ed25519+ML-DSA-65"
    run(tmp_path, "seal", "--to", tmp_path / "me.pub.json", "--sign", report, tmp_path / "r.sealed")
    run(tmp_path, "open", "--signer", tmp_path / "me.pub.json", tmp_path / "r.sealed", tmp_path / "r.opened")
    assert (tmp_path / "r.opened").read_text() == report.read_text()
    run(tmp_path, "sign", report, tmp_path / "r.sig")
    assert "signature OK" in run(tmp_path, "verify", "--pub", tmp_path / "me.pub.json", report, tmp_path / "r.sig").stdout
    report.write_text("tampered")
    assert run(tmp_path, "verify", "--pub", tmp_path / "me.pub.json", report, tmp_path / "r.sig", check=False).returncode == 1


def test_errors_are_reported_without_traceback(tmp_path):
    proc = run(tmp_path, "encrypt", tmp_path / "missing", tmp_path / "x", check=False)
    assert proc.returncode == 1 and "Traceback" not in proc.stderr


def test_secrets_never_on_argv_or_stdout(tmp_path):
    run(tmp_path, "keys", "create")
    kid = json.loads(run(tmp_path, "keys", "list").stdout)[0]["kid"]
    material = (tmp_path / "keys" / "material" / f"{kid}.key").read_bytes().hex()
    for args in (("status",), ("keys", "list"), ("selftest",)):
        assert material not in run(tmp_path, *args).stdout

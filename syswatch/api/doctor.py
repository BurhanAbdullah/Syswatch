"""Read-only, best-effort SYSWATCH installation diagnostics.

The doctor deliberately does not repair, rewrite, delete, or create application
state. Unknown checks are reported as unknown rather than being treated as
healthy. It uses only the Python standard library.
"""
from __future__ import annotations

import argparse
import json
import ipaddress
import os
import platform
import shutil
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
from urllib.parse import urlsplit
from pathlib import Path
from typing import Any

DEFAULT_ROOT = Path(__file__).resolve().parents[2]
EXPECTED_HEALTH = {"ok": True, "service": "syswatch", "agent": "online"}


def _check(status: str, details: str, *, critical: bool = False) -> dict[str, Any]:
    return {"status": status, "critical": critical, "details": details}


def _available_memory() -> int | None:
    """Return available memory in bytes on Linux, otherwise None."""
    meminfo = Path("/proc/meminfo")
    try:
        for line in meminfo.read_text(encoding="ascii").splitlines():
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


def _service_status() -> dict[str, Any]:
    if platform.system() != "Linux":
        return _check("not_applicable", "systemd service checks are Linux-specific")
    if not Path("/run/systemd/system").exists():
        return _check("unknown", "systemd is not detected; service state was not queried")
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return _check("unavailable", "systemctl executable is missing", critical=True)
    try:
        proc = subprocess.run(
            [systemctl, "is-active", "syswatch.service"],
            capture_output=True, text=True, timeout=4, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return _check("unknown", f"could not query service state: {exc}", critical=True)
    state = (proc.stdout or proc.stderr).strip() or "unknown"
    if proc.returncode == 0 and state == "active":
        return _check("healthy", "syswatch.service is active")
    return _check("degraded", f"syswatch.service state: {state}")


def _api_status(url: str | None) -> dict[str, Any]:
    if not url:
        return _check("not_checked", "set SYSWATCH_DOCTOR_API_URL to opt in to a localhost health probe")
    try:
        parsed = urlsplit(url)
        host = parsed.hostname or ""
        # Require a numeric loopback literal. Accepting the hostname "localhost"
        # would depend on resolver configuration; accepting proxies could also
        # send a nominally local request to a remote intermediary.
        try:
            is_loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            is_loopback = False
        if parsed.scheme != "http" or not is_loopback or parsed.username or parsed.password:
            return _check("rejected", "health probe is restricted to unauthenticated HTTP on a numeric loopback address")
        request = urllib.request.Request(url, headers={"Accept": "application/json"})

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
        with opener.open(request, timeout=2) as response:
            payload = json.load(response)
            if response.status == 200 and payload == EXPECTED_HEALTH:
                return _check("healthy", "exact SYSWATCH health contract verified")
            return _check("failed", "health endpoint returned an unexpected status or payload", critical=True)
    except (OSError, ValueError, urllib.error.URLError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        return _check("unavailable", f"health endpoint could not be verified: {exc}")


def collect_diagnostics(
    root: str | Path | None = None,
    state_dir: str | Path | None = None,
    *,
    check_api: bool = False,
) -> dict[str, Any]:
    """Collect diagnostics without mutating the installation or state."""
    app_root = Path(root or os.environ.get("SYSWATCH_ROOT", DEFAULT_ROOT)).expanduser()
    state_path = Path(
        state_dir or os.environ.get("SYSWATCH_STATE_DIR", "/var/lib/syswatch")
    ).expanduser()

    checks: dict[str, dict[str, Any]] = {}
    root_exists = app_root.is_dir()
    checks["application_root"] = _check(
        "healthy" if root_exists else "missing",
        str(app_root),
        critical=True,
    )

    if state_path.exists():
        state_status = "healthy" if state_path.is_dir() else "invalid"
        state_details = f"{state_path} ({'directory' if state_path.is_dir() else 'not a directory'})"
        state_critical = not state_path.is_dir()
    else:
        state_status = "not_initialized"
        state_details = f"{state_path} does not exist; doctor did not create it"
        state_critical = False
    checks["state_directory"] = _check(state_status, state_details, critical=state_critical)

    try:
        usage_path = app_root if root_exists else app_root.parent
        usage = shutil.disk_usage(usage_path)
        checks["disk_space"] = _check(
            "healthy" if usage.free > 50 * 1024 * 1024 else "warning",
            f"{usage.free} bytes free on filesystem containing {usage_path}",
        )
    except OSError as exc:
        checks["disk_space"] = _check("unknown", f"disk usage unavailable: {exc}")

    checks["application_permissions"] = _check(
        "healthy" if root_exists and os.access(app_root, os.R_OK | os.X_OK) else "warning",
        "application root is readable/traversable" if root_exists and os.access(app_root, os.R_OK | os.X_OK)
        else "application root is missing or not readable/traversable",
        critical=root_exists and not os.access(app_root, os.R_OK | os.X_OK),
    )
    if state_path.exists():
        writable = os.access(state_path, os.W_OK | os.X_OK)
        checks["state_permissions"] = _check(
            "healthy" if writable else "warning",
            "state directory is writable" if writable else "state directory is not writable by this user",
        )
    else:
        checks["state_permissions"] = _check(
            "unknown", "state permissions cannot be assessed before the directory exists"
        )

    agents = app_root / "syswatch" / "agents"
    collector_count = 0
    if agents.is_dir():
        collector_count = sum(1 for p in agents.iterdir() if p.is_file() and p.suffix in {".py", ".sh"})
    checks["collectors"] = _check(
        "healthy" if collector_count else "unknown",
        f"{collector_count} top-level Python/shell collector files found under {agents}",
        critical=root_exists and not agents.is_dir(),
    )

    runtime_supported = (3, 10) <= sys.version_info < (3, 14)
    checks["python_runtime"] = _check(
        "healthy" if runtime_supported else ("unsupported" if sys.version_info < (3, 10) else "unvalidated"),
        f"{platform.python_version()} ({platform.python_implementation()}); CI validation matrix: 3.10–3.13",
        critical=sys.version_info < (3, 10),
    )
    checks["configuration_schema"] = _check(
        "not_assessed",
        "no single authoritative application configuration schema is currently wired into doctor",
    )
    checks["cryptographic_provider"] = _check(
        "healthy" if getattr(ssl, "OPENSSL_VERSION", "") else "unknown",
        getattr(ssl, "OPENSSL_VERSION", "OpenSSL provider unavailable"),
    )
    checks["service"] = _service_status()
    checks["api_health"] = _api_status(
        os.environ.get("SYSWATCH_DOCTOR_API_URL", "http://127.0.0.1:8080/api/health")
        if check_api else None
    )

    critical_failures = [
        name for name, item in checks.items()
        if item["critical"] and item["status"] not in {"healthy", "not_applicable"}
    ]
    degraded = [
        name for name, item in checks.items()
        if item["status"] in {"warning", "degraded", "unavailable", "unknown", "not_initialized", "not_checked", "not_assessed", "unvalidated", "rejected"}
    ]
    overall = "critical" if critical_failures else ("degraded" if degraded else "healthy")

    return {
        "schema_version": 1,
        "product": "SYSWATCH",
        "diagnostic": "doctor",
        "read_only": True,
        "overall": overall,
        "critical_failures": critical_failures,
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
            "python": platform.python_version(),
            "implementation": platform.python_implementation(),
            "openssl": getattr(ssl, "OPENSSL_VERSION", None),
            "available_memory_bytes": _available_memory(),
        },
        "paths": {"application_root": str(app_root), "state_directory": str(state_path)},
        "checks": checks,
        "limitations": [
            "Diagnostics are best-effort and do not prove that the endpoint is secure.",
            "Configuration schema validation is not reported until a single authoritative schema is integrated.",
            "Collector file presence does not prove that collectors are running or complete.",
            "A local health response does not prove detection effectiveness or cryptographic integrity.",
        ],
    }


def _write_json_atomic(destination: Path, payload: dict[str, Any]) -> None:
    """Write an explicitly requested report atomically with owner-only permissions."""
    destination = destination.expanduser()
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + f".tmp-{os.getpid()}")
    data = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, destination)
        try:
            os.chmod(destination, 0o600)
        except OSError:
            pass
    except Exception:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="syswatch doctor")
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    parser.add_argument("--output", help="write a JSON report atomically to this path")
    parser.add_argument("--check-api", action="store_true", help="probe the configured localhost health URL")
    args = parser.parse_args(argv)

    report = collect_diagnostics(check_api=args.check_api)
    if args.output:
        try:
            _write_json_atomic(Path(args.output), report)
        except OSError as exc:
            print(f"SYSWATCH doctor: could not write report: {exc}", file=sys.stderr)
            return 2

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"SYSWATCH doctor — {report['overall'].upper()} (read-only)")
        print(f"Platform: {report['platform']['system']} {report['platform']['release']} / {report['platform']['machine']}")
        print(f"Python: {report['platform']['python']}")
        print(f"OpenSSL: {report['platform']['openssl']}")
        for name, item in report["checks"].items():
            print(f"  {name}: {item['status']} — {item['details']}")
        if args.output:
            print(f"JSON report: {Path(args.output).expanduser()}")

    return 0 if report["overall"] == "healthy" else 1


if __name__ == "__main__":
    raise SystemExit(main())

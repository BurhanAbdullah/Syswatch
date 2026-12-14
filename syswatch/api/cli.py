#!/usr/bin/env python3
"""Small, dependency-free command helpers used by the SYSWATCH launcher."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# Direct script execution puts syswatch/api, not the repository root, on
# sys.path. Add the root explicitly so the shared package imports reliably.
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from syswatch.api.doctor import main as run_doctor


def run_scan() -> int:
    engine = ROOT / "syswatch" / "core" / "engine.sh"
    if not engine.exists():
        print(json.dumps({"ok": False, "error": "Security engine not found"}, indent=2))
        return 1
    try:
        proc = subprocess.run(
            ["bash", str(engine)], cwd=str(engine.parent.parent), text=True,
            capture_output=True, timeout=120, check=False,
        )
    except subprocess.TimeoutExpired:
        print(json.dumps({"ok": False, "error": "Scan timed out after 120 seconds"}, indent=2))
        return 1
    output = (proc.stdout + proc.stderr).strip()
    print(json.dumps({"ok": proc.returncode == 0, "exit_code": proc.returncode, "output": output[-12000:]}, indent=2))
    return proc.returncode


def _load_licensing():
    sys.path.insert(0, str(ROOT / "syswatch" / "licensing"))
    import license as lic  # type: ignore
    return lic


def run_license(argv: list[str]) -> int:
    lic = _load_licensing()
    action = argv[0] if argv else "status"

    if action in {"status", "show"}:
        result = lic.current_license(refresh=True)
        print(json.dumps(result.summary(), indent=2))
        return 0 if result.valid or result.edition == lic.COMMUNITY else 2

    if action == "install":
        if len(argv) < 2:
            print("Usage: syswatch license install <path-to-license.key>", file=sys.stderr)
            return 2
        src = Path(argv[1])
        if not src.is_file():
            print(f"License file not found: {src}", file=sys.stderr)
            return 2
        token = src.read_text(encoding="utf-8")
        checked = lic.parse_token(token)
        if not checked.valid:
            print(f"Refusing to install an invalid license: {checked.reason}", file=sys.stderr)
            return 2
        target = Path(os.environ.get("SYSWATCH_LICENSE_FILE", "/etc/syswatch/license.key"))
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(token if token.endswith("\n") else token + "\n", encoding="utf-8")
            os.chmod(target, 0o644)
        except OSError as exc:
            print(f"Could not write license to {target}: {exc}", file=sys.stderr)
            print("Try again with sudo, or set SYSWATCH_LICENSE_FILE to a writable path.", file=sys.stderr)
            return 1
        print(json.dumps({"installed": str(target), **checked.summary()}, indent=2))
        return 0

    print("Usage: syswatch license <status|install <file>|show>", file=sys.stderr)
    return 2


def run_token(argv: list[str]) -> int:
    """syswatch token create <file> [--group]: write a random API bearer token (never printed)."""
    import secrets
    if len(argv) < 2 or argv[0] != "create" or (len(argv) > 2 and argv[2:] != ["--group"]):
        print("usage: syswatch token create <file> [--group]", file=sys.stderr)
        return 2
    mode = 0o640 if "--group" in argv else 0o600
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(argv[1], flags, mode)
    except FileExistsError:
        print(f"SYSWATCH: refusing to overwrite {argv[1]}", file=sys.stderr)
        return 1
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(secrets.token_urlsafe(32) + "\n")
    if os.name != "nt":
        os.chmod(argv[1], mode)
    print(f"API token written to {argv[1]} (mode {oct(mode)}); set SYSWATCH_API_TOKEN_FILE to enable authentication.")
    return 0


def main(argv: list[str]) -> int:
    command = argv[0] if argv else "help"
    if command == "scan":
        return run_scan()
    if command == "doctor":
        return run_doctor(argv[1:])
    if command == "license":
        return run_license(argv[1:])
    if command == "token":
        return run_token(argv[1:])
    if command == "crypto":
        try:
            from syswatch.security.cli import main as run_crypto
        except ImportError as exc:  # optional component
            print(f"SYSWATCH crypto is unavailable: {exc}", file=sys.stderr)
            return 1
        return run_crypto(argv[1:])
    if command in {"help", "-h", "--help"}:
        print("Usage: syswatch <start|stop|restart|status|health|dashboard|open|logs|scan|demo|signal|license|crypto|token|version|doctor|uninstall>")
        return 0
    print(f"Unknown internal command: {command}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

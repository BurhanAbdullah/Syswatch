"""Windows entrypoint for SYSWATCH.

    syswatch.exe              run the loopback dashboard in the console (development / portable ZIP)
    syswatch.exe service      run under the Windows Service Control Manager (installed builds)
    syswatch.exe crypto ...   encryption / key management / post-quantum tools (DPAPI key backend)
    syswatch.exe version      print the build version

Telemetry is read-only. No firewall, process, service, registry or
filesystem mutation is performed by the monitoring code.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

VERSION_FILE = "VERSION"

# Source-tree runs: make the package and the flat agent/integrity/licensing modules importable.
# (Frozen builds bundle them; these paths then do not exist and are skipped.)
_SRC = Path(__file__).resolve().parents[1]
for _p in (_SRC, _SRC / "syswatch" / "agent", _SRC / "syswatch" / "integrity", _SRC / "syswatch" / "licensing"):
    if (_p / "syswatch").is_dir() or _p.name in ("agent", "integrity", "licensing"):
        if _p.is_dir() and str(_p) not in sys.path:
            sys.path.insert(0, str(_p))


def _bundle_root() -> Path:
    # PyInstaller extracts/places bundled data under _MEIPASS; source runs use the repo root.
    return Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))


def _version() -> str:
    try:
        return (_bundle_root() / VERSION_FILE).read_text(encoding="utf-8").strip()
    except OSError:
        return "development build"


def _event_log(message: str, error: bool = False) -> None:
    """Write to the Windows Application event log (source registered by the installer)."""
    try:
        import ctypes
        advapi = ctypes.WinDLL("advapi32")
        handle = advapi.RegisterEventSourceW(None, "SYSWATCH")
        if handle:
            strings = (ctypes.c_wchar_p * 1)(message)
            advapi.ReportEventW(handle, 0x0001 if error else 0x0004, 0, 1000, None, 1, 0, strings, None)
            advapi.DeregisterEventSource(handle)
    except Exception:
        pass


def _configure_logging(state_dir: Path):
    import logging
    import logging.handlers
    log_dir = state_dir.parent / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    handler = logging.handlers.RotatingFileHandler(log_dir / "service.log", maxBytes=2 * 1024 * 1024, backupCount=3,
                                                   encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logger = logging.getLogger("syswatch")
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    return logger


def _load_server(service: bool):
    from syswatch import platform_runtime
    state = platform_runtime.prepare_environment(service=service)
    from syswatch.api import server
    platform_runtime.configure(server, "windows")
    server.WEB = _bundle_root() / "web"
    return server, state


def _startup_checks() -> None:
    try:
        import startup as _startup
        _startup.run_startup_checks(_bundle_root())
    except SystemExit:
        raise
    except Exception as exc:
        print(f"[SYSWATCH] startup checks unavailable: {exc}")


def run_console() -> int:
    server, _ = _load_server(service=False)
    _startup_checks()
    server.validate_bind(server.HOST, server.PORT)
    server.validate_auth()
    print(f"SYSWATCH Windows dashboard: http://{server.HOST}:{server.PORT}")
    server.ThreadingHTTPServer((server.HOST, server.PORT), server.Handler).serve_forever()
    return 0


def run_window() -> int:
    """Dashboard in its own native window (no browser). Used by the Start Menu shortcut."""
    from syswatch.desktop import window
    server, _ = _load_server(service=False)
    _startup_checks()
    server.validate_bind(server.HOST, server.PORT)
    server.validate_auth()
    try:
        httpd = server.ThreadingHTTPServer((server.HOST, server.PORT), server.Handler)
    except OSError:
        httpd = None  # the background service already owns the port: attach to it
    return window.run_window(httpd, server.HOST, server.PORT, token=server.api_token())


def run_service() -> int:
    from syswatch import windows_service
    holder: dict = {}

    def run_server(ready):
        server, state = _load_server(service=True)
        logger = _configure_logging(state)
        server.Handler.log_message = lambda self, fmt, *args: logger.info(fmt % args)
        _startup_checks()
        server.validate_bind(server.HOST, server.PORT)
        server.validate_auth()
        httpd = server.ThreadingHTTPServer((server.HOST, server.PORT), server.Handler)
        holder["httpd"] = httpd
        logger.info("SYSWATCH service %s listening on %s:%s", _version(), server.HOST, server.PORT)
        _event_log(f"SYSWATCH service started ({_version()}) on {server.HOST}:{server.PORT}")
        ready.set()
        try:
            httpd.serve_forever()
        finally:
            httpd.server_close()
            logger.info("SYSWATCH service stopped")
            _event_log("SYSWATCH service stopped")

    def shutdown_server():
        httpd = holder.get("httpd")
        if httpd is not None:
            httpd.shutdown()

    return windows_service.run_as_service(run_server, shutdown_server)


def run_signal(argv: list[str], service_state: bool) -> int:
    """Feed one normalized signal (or the demo chain) into the causal engine."""
    import json
    from syswatch import platform_runtime
    platform_runtime.prepare_environment(service=service_state)
    import causal_engine  # type: ignore
    if argv and argv[0] == "--demo":
        for kind, detail in (("new_port", "Port 2222 opened"), ("reverse_shell", "shell spawned"),
                             ("file_write_tmp", "temp implant written"), ("outbound_c2", "external connection")):
            causal_engine.engine.ingest(kind, detail)
    elif argv:
        try:
            event = causal_engine.engine.ingest(argv[0], argv[1] if len(argv) > 1 else "")
        except ValueError as exc:
            print(f"SYSWATCH: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(event, indent=2))
    else:
        print("usage: syswatch signal TYPE [DETAIL] | syswatch demo", file=sys.stderr)
        return 2
    print(json.dumps(causal_engine.engine.summary()["level"]))
    return 0


def main(argv: list[str]) -> int:
    command = argv[0] if argv else "console"
    if command == "service":
        return run_service()
    if command == "crypto":
        os.environ.setdefault("SYSWATCH_KEY_BACKEND", "dpapi")
        from syswatch.security.cli import main as crypto_main
        return crypto_main(argv[1:])
    if command == "signal":
        return run_signal(argv[1:], service_state=os.environ.get("SYSWATCH_USER_STATE") != "1")
    if command == "demo":
        return run_signal(["--demo"], service_state=os.environ.get("SYSWATCH_USER_STATE") != "1")
    if command in ("version", "--version"):
        print(f"SYSWATCH {_version()}")
        return 0
    if command in ("console", "dashboard"):
        return run_console()
    if command == "window":
        return run_window()
    print("usage: syswatch.exe [window|console|service|crypto ...|version]", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

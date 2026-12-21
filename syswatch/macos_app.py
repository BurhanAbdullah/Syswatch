"""macOS entrypoint for SYSWATCH.

    syswatch                 run the loopback dashboard in the foreground (user / development)
    syswatch daemon          foreground mode for launchd (LaunchDaemon com.syswatch.agent, user _syswatch)
    syswatch crypto ...      encryption / key management / post-quantum tools
    syswatch version         print the build version

launchd owns the lifecycle: SIGTERM (``launchctl bootout`` / ``kickstart -k``)
shuts the HTTP server down cleanly; KeepAlive restarts it after a crash.
"""
from __future__ import annotations

import os
import signal
import sys
import threading
from pathlib import Path

# Source-tree runs: make the package and the flat agent/integrity/licensing modules importable.
# (Frozen builds bundle them; these paths then do not exist and are skipped.)
_SRC = Path(__file__).resolve().parents[1]
for _p in (_SRC, _SRC / "syswatch" / "agent", _SRC / "syswatch" / "integrity", _SRC / "syswatch" / "licensing"):
    if (_p / "syswatch").is_dir() or _p.name in ("agent", "integrity", "licensing"):
        if _p.is_dir() and str(_p) not in sys.path:
            sys.path.insert(0, str(_p))


def _bundle_root() -> Path:
    return Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))


def _version() -> str:
    try:
        return (_bundle_root() / "VERSION").read_text(encoding="utf-8").strip()
    except OSError:
        return "development build"


def run(daemon: bool) -> int:
    from syswatch import platform_runtime
    platform_runtime.prepare_environment(service=daemon)
    from syswatch.api import server
    platform_runtime.configure(server, "macos")
    server.WEB = _bundle_root() / "web"
    try:
        import startup as _startup
        _startup.run_startup_checks(_bundle_root())
    except SystemExit:
        raise
    except Exception as exc:
        print(f"[SYSWATCH] startup checks unavailable: {exc}", flush=True)
    server.validate_bind(server.HOST, server.PORT)
    server.validate_auth()
    httpd = server.ThreadingHTTPServer((server.HOST, server.PORT), server.Handler)

    def stop(_signum, _frame):
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    print(f"SYSWATCH {_version()} macOS {'daemon' if daemon else 'dashboard'}: http://{server.HOST}:{server.PORT}",
          flush=True)
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()
        print("SYSWATCH stopped", flush=True)
    return 0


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


def run_webscan(argv: list[str], service_state: bool) -> int:
    """Scan web server access logs and report new probes, with their source IPs."""
    import json
    from syswatch import platform_runtime
    from syswatch.agent import web_access_logs
    platform_runtime.prepare_environment(service=service_state)
    import causal_engine  # type: ignore
    paths = argv or [p for p in web_access_logs.DEFAULT_LOGS if os.path.isfile(p)]
    state = f"{causal_engine.engine.state}.webseen"
    seen = web_access_logs.load_seen(state)
    added = web_access_logs.ingest_scan(causal_engine.engine, paths, seen)
    web_access_logs.save_seen(state, seen)
    print(json.dumps({"logs": paths, "new_signals": added}))
    return 0


def run_window() -> int:
    """Dashboard in its own native window (no browser)."""
    from syswatch import platform_runtime
    platform_runtime.prepare_environment(service=False)
    from syswatch.api import server
    platform_runtime.configure(server, "macos")
    server.WEB = _bundle_root() / "web"
    server.validate_bind(server.HOST, server.PORT)
    server.validate_auth()
    from syswatch.desktop import window
    httpd = server.ThreadingHTTPServer((server.HOST, server.PORT), server.Handler)
    return window.run_window(httpd, server.HOST, server.PORT, token=server.api_token())


def main(argv: list[str]) -> int:
    command = argv[0] if argv else "console"
    if command == "daemon":
        return run(daemon=True)
    if command == "window":
        return run_window()
    if command in ("console", "dashboard"):
        return run(daemon=False)
    if command == "crypto":
        os.environ.setdefault("SYSWATCH_KEY_BACKEND", "keychain")
        from syswatch.security.cli import main as crypto_main
        return crypto_main(argv[1:])
    if command == "signal":
        return run_signal(argv[1:], service_state=os.environ.get("SYSWATCH_USER_STATE") != "1")
    if command == "demo":
        return run_signal(["--demo"], service_state=os.environ.get("SYSWATCH_USER_STATE") != "1")
    if command == "webscan":
        return run_webscan(argv[1:], service_state=os.environ.get("SYSWATCH_USER_STATE") != "1")
    if command in ("version", "--version"):
        print(f"SYSWATCH {_version()}")
        return 0
    print("usage: syswatch [window|console|daemon|crypto ...|version]", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

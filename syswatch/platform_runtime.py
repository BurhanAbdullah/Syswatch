"""Select native, read-only telemetry adapters for the current OS.

Linux uses the collectors built into ``syswatch.api.server`` (``/proc``,
``/sys``, ``ss``). Windows and macOS replace them with separate adapters
(``platform_windows``, ``platform_macos``) instead of pretending Linux
interfaces exist. Anything an adapter cannot observe without elevation or
an entitlement is reported as unavailable, never fabricated.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path


def default_state_dir(service: bool) -> Path:
    if sys.platform.startswith("win"):
        if service:
            return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "SYSWATCH" / "state"
        return Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")) / "SYSWATCH" / "state"
    if sys.platform == "darwin":
        if service:
            return Path("/Library/Application Support/SYSWATCH/state")
        return Path.home() / "Library" / "Application Support" / "SYSWATCH" / "state"
    return Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local" / "state")) / "syswatch"


def prepare_environment(service: bool) -> Path:
    """Must run BEFORE importing syswatch.api.server (the causal engine opens state at import)."""
    state = Path(os.environ.setdefault("SYSWATCH_STATE_DIR", str(default_state_dir(service))))
    state.mkdir(parents=True, exist_ok=True)
    return state


def _unavailable(reason: str):
    def collector(*_args, **_kwargs):
        return {"status": "UNAVAILABLE", "source": reason, "actions_taken": False, "security_verdict": "NONE"}
    return collector


def configure(server, platform_name: str | None = None) -> str:
    name = platform_name or ("windows" if sys.platform.startswith("win") else
                             "macos" if sys.platform == "darwin" else "linux")
    if name == "linux":
        return name
    if name == "windows":
        from syswatch import platform_windows as native
        nameservers = native.nameservers
    elif name == "macos":
        from syswatch import platform_macos as native
        nameservers = None
    else:
        raise ValueError(f"unsupported platform {name}")

    for attr in ("cpu_percent", "memory_percent", "ports", "network_interfaces", "wifi_security", "firewall_health",
                 "ssh_health", "load_metrics", "process_lineage", "metrics"):
        setattr(server, attr, getattr(native, attr))

    try:
        sys.path.insert(0, str(Path(server.__file__).resolve().parents[1] / "agent"))
        import network_intelligence as ni  # type: ignore
        import filesystem_behavior as fb  # type: ignore

        def network_collect():
            result = ni.collect(resolv_path="/etc/resolv.conf", ss_text=native.connection_lines())
            result["source"] = f"{name}-netstat"
            if nameservers is not None:
                result["dns"] = {"nameservers": nameservers()}
            return result

        def filesystem_collect():
            state = Path(os.environ["SYSWATCH_STATE_DIR"]) / "filesystem-baseline.json"
            return fb.collect(roots=native.filesystem_roots(), state_path=state, max_files=1000, max_depth=2)

        server.network_intelligence = network_collect
        server.filesystem_behavior = filesystem_collect
    except Exception:
        server.network_intelligence = _unavailable(f"{name}_network_adapter_unavailable")
        server.filesystem_behavior = _unavailable(f"{name}_filesystem_adapter_unavailable")

    # The legacy Linux shell scan engine has no Windows/macOS equivalent, so
    # Windows and macOS use the native cross-platform posture scan instead.
    try:
        from syswatch import scan as _scan
        server.run_scan = _scan.run_scan
    except Exception:
        server.run_scan = lambda: {"ok": False, "status": "UNAVAILABLE",
                                   "error": f"scan unavailable ({name})", "actions_taken": False}
    return name

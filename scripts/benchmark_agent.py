#!/usr/bin/env python3
"""Measure SYSWATCH agent/API performance on the current host (Linux /proc metrics).

Writes machine-readable JSON. All numbers are measured in this run; nothing is
estimated. Usage: python3 scripts/benchmark_agent.py [output.json]
"""
from __future__ import annotations

import json
import os
import platform
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "syswatch" / "agent"))


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def get(url: str) -> float:
    start = time.perf_counter()
    with urllib.request.urlopen(url, timeout=10) as r:
        r.read()
    return time.perf_counter() - start


def proc_stats(pid: int) -> dict:
    status = Path(f"/proc/{pid}/status").read_text()
    rss_kb = int(next(line.split()[1] for line in status.splitlines() if line.startswith("VmRSS:")))
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    ticks = os.sysconf("SC_CLK_TCK")
    return {"rss_mib": round(rss_kb / 1024, 1), "cpu_seconds": (int(fields[11]) + int(fields[12])) / ticks}


def main() -> int:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "results" / "benchmarks" / "agent-linux.json"
    result = {"environment": {"python": platform.python_version(), "platform": platform.platform(),
                              "machine": platform.machine(), "cpu_count": os.cpu_count(),
                              "measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}}
    with tempfile.TemporaryDirectory() as state:
        # Ingestion throughput and detection latency (in-process engine, persisted state).
        from causal_engine import Engine
        engine = Engine(Path(state) / "bench_state.json")
        n = 300
        start = time.perf_counter()
        for i in range(n):
            engine.ingest("ssh_failure", f"bench {i}")
        result["event_ingestion_events_per_s"] = round(n / (time.perf_counter() - start), 1)
        latencies = []
        for _ in range(30):
            engine.events.clear()
            engine.ingest("new_port", "p")
            t0 = time.perf_counter()
            engine.ingest("reverse_shell", "r")
            assert engine.summary()["chains"]
            latencies.append(time.perf_counter() - t0)
        result["detection_latency_ms_median"] = round(statistics.median(latencies) * 1000, 2)

        # Service startup, API latency, steady-state resources, shutdown.
        port = free_port()
        env = dict(os.environ, SYSWATCH_STATE_DIR=state, SYSWATCH_PORT=str(port))
        t0 = time.perf_counter()
        proc = subprocess.Popen([sys.executable, str(ROOT / "syswatch" / "api" / "server.py")], env=env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        base = f"http://127.0.0.1:{port}"
        while True:
            try:
                get(base + "/api/health")
                break
            except OSError:
                if time.perf_counter() - t0 > 30:
                    raise
                time.sleep(0.02)
        result["startup_to_healthy_ms"] = round((time.perf_counter() - t0) * 1000, 1)
        idle_before = proc_stats(proc.pid)
        time.sleep(5)
        idle_after = proc_stats(proc.pid)
        result["idle_cpu_percent_over_5s"] = round((idle_after["cpu_seconds"] - idle_before["cpu_seconds"]) / 5 * 100, 2)
        result["idle_rss_mib"] = idle_after["rss_mib"]
        api = {}
        for path in ("/api/health", "/api/metrics", "/api/processes", "/api/agent", "/api/network-intelligence",
                     "/api/policy-evidence", "/api/crypto", "/"):
            samples = [get(base + path) for _ in range(20)]
            api[path] = {"median_ms": round(statistics.median(samples) * 1000, 2),
                         "max_ms": round(max(samples) * 1000, 2)}
        result["api_response"] = api
        result["dashboard_response_ms_median"] = api["/"]["median_ms"]
        result["loaded_rss_mib"] = proc_stats(proc.pid)["rss_mib"]
        t0 = time.perf_counter()
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=30)
        result["shutdown_ms"] = round((time.perf_counter() - t0) * 1000, 1)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

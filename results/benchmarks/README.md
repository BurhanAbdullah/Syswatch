# Benchmarks (measured only)

| File | Machine | Produced by |
|---|---|---|
| `agent-linux-x86_64.json` | 2 vCPU Intel Xeon @ 2.30 GHz VM, Linux 6.18, Python 3.13 (development workspace) | `python3 scripts/benchmark_agent.py` |
| `crypto-linux-x86_64.json` | same VM, 200 iterations | `syswatch crypto bench` equivalent (`syswatch.security.benchmark.run()`) |
| `crypto-ci-ubuntu-24.04-x64-ci.json` | GitHub-hosted `ubuntu-24.04`, 20 iterations | `platforms.yml` job 150144527796 |
| `crypto-ci-windows-2025-x64.json` | GitHub-hosted `windows-2025`, 20 iterations | `platforms.yml` job 150144527923 |
| `crypto-ci-macos-15-arm64.json` | GitHub-hosted `macos-15` (Apple Silicon), 20 iterations | `platforms.yml` job 150144527774 |

Shared CI runners are noisy, and quick mode uses 20 iterations. Compare runs only within one file. Values from different machines are **not** comparable. No low-end or physical hardware was measured. Agent CPU/memory/API figures exist for Linux only.

Headline (development VM, medians): service startup to healthy 73 ms; idle RSS 23.6 MiB (32.0 MiB after exercising every endpoint); idle CPU 0.0 % over 5 s; `/api/health` 0.6 ms; `/api/metrics` 87 ms; dashboard page 0.9 ms; event ingestion ~1,600 events/s (each event fsync'd); detection latency 0.26 ms; shutdown 1.2 ms. AES-256-GCM ~4.5 GB/s (16 MiB); X-Wing encapsulate/decapsulate 96/157 µs; ML-DSA-65 sign/verify 142/38 µs.

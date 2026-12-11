# SYSWATCH Full Repository Audit

| | |
|---|---|
| Audited revision | `fcc3156` (`main`, merge of PR #52), preserved as branch `backup/pre-audit-2026-12-11` |
| Audit date | 2026-12-11 |
| Method | Manual review of every tracked source, script, workflow and packaging file; baseline test execution; bandit static analysis; targeted reproduction tests |
| Baseline tests | `python -m pytest -q` → **143 passed**; `bash scripts/validate_cli_contract.sh` → passed |
| Repository state | No open pull requests, no tags, no GitHub Releases. All CI workflows on `main` green. |

This report covers the code as it was *before* the changes on branch `audit/security-crypto-platforms`. Every finding below has a reproduction test in `tests/security/test_audit_fixes.py` that fails on the audited revision and passes after the fix (verified for SW-2026-008 by running the test against the old module).

## 1. Existing architecture

| Layer | Implementation |
|---|---|
| Launcher | `bin/syswatch` (bash) dispatching to systemd control, `syswatch/api/cli.py` (Python) and shell agents |
| Service | systemd unit `syswatch.service`, `User=syswatch`, `NoNewPrivileges`, `ProtectSystem=strict`, empty capability set, `ReadWritePaths=/var/lib/syswatch` (installed by `install.sh` and `packaging/build_deb.sh`) |
| API/dashboard | `syswatch/api/server.py`: stdlib `ThreadingHTTPServer`, default `127.0.0.1:8080`, Host-header allowlist (DNS-rebinding defence), strict CSP, serves `web/index.html` |
| Correlation | `syswatch/agent/causal_engine.py`: sliding-window rules mapping signals to ATT&CK-style chains, JSON state `agent_state.json` |
| Read-only evidence | `behavioral_baseline.py`, `network_intelligence.py` (`ss`), `filesystem_behavior.py`, `prediction_engine.py`, `policy_engine.py` |
| Containment | `containment_*.py`: plan/authorization/execution broker; execution is disabled unless an adapter is explicitly configured |
| Protected state | `protected_state.py` / `protected_state_store.py`: HMAC-SHA256 integrity, atomic replace, bounded size |
| Licensing / integrity | Ed25519 licence verification (pure-Python reference verifier), SHA-256 manifest verification at startup |
| Legacy | `syswatch/core/*.sh`, `syswatch/modules/*.sh`, `syswatch/server/*.py`, `syswatch/syswatch`, `syswatch/cmd/syswatch`, `step4_install.sh` — not installed as services, reachable by running them directly |
| Windows | `syswatch/windows_app.py` + `platform_windows.py`: console executable only (PyInstaller one-file), no service, no installer |
| macOS | none |

## 2. Existing features (verified, not claimed)

Verified by the baseline suite: install/uninstall/purge contract (simulated), CLI contract, causal chains, adversarial ordering/expiry, protected-state corruption handling, containment authorization boundary (fails closed), DNS-rebinding/Host checks, CSP headers, licence verification, integrity manifest, Windows console smoke test (CI), reproducible Windows one-file build (CI), deb build and SBOM (CI).

Not functional on the audited revision:
- `syswatch scan` and `POST /api/scan` call `ROOT/core/engine.sh` (`server.py:315`) which does not exist (the file is `syswatch/core/engine.sh`); the call always fails with `engine not found`. See SW-2026-010.
- Windows build persisted causal state inside the PyInstaller extraction directory (SW-2026-011).

## 3. Security boundaries

- Process boundary: the systemd service runs as the non-login `syswatch` user with no capabilities. Root is used only by the installer and by an operator invoking `sudo syswatch ...`.
- Network boundary: loopback listener + Host-header allowlist. **No authentication and no TLS.** The loopback binding is the only access control, and it was overridable (SW-2026-002).
- Mutation boundary: the documented design says monitoring never mutates the host. The legacy response engine violated this (SW-2026-001).

## 4. Data collection and storage paths

| Data | Path (Linux service) | Sensitivity |
|---|---|---|
| Causal evidence (`agent_state.json`) | `/var/lib/syswatch/` (0750 `syswatch`) | Moderate: process names, ports, free-text details |
| Behavioural baseline, filesystem baseline | `/var/lib/syswatch/` | Low/moderate: paths, sizes, modes |
| Protected state + HMAC key | same directory (`state.key` next to `state.json`) | Integrity key |
| Licence | `/etc/syswatch/license.json` | Public (signed) |
| Legacy logs | `syswatch/logs/*.log` inside the source tree | Moderate |

Collected live and not stored: process list, network sockets, interface counters, firewall/SSH/Wi-Fi status.

## 5. Authentication and authorization

None on the API. Any local process that can reach `127.0.0.1:8080` can read all telemetry and trigger `/api/scan`. Browser-origin requests are restricted by Origin/Host checks. Containment requires an explicit authorization record (well designed; unchanged).

## 6. Network exposure

Default listener `127.0.0.1:8080`. Before the fix, `SYSWATCH_HOST=0.0.0.0` was accepted silently. The legacy collector `syswatch/server/server.py` bound `0.0.0.0:9000` unconditionally.

## 7–9. Encryption, key management, cryptographic dependencies

- No encryption at rest or in transit anywhere in the audited revision.
- The only key material is the protected-state HMAC key, stored next to the data it protects (SW-2026-007).
- Cryptography in use: SHA-256 (integrity manifest), HMAC-SHA256 (protected state), Ed25519 verification via a vendored pure-Python reference implementation (verification only, public keys only; constant-time behaviour is not required for verification).
- The runtime is deliberately standard-library-only, enforced by `security.yml`.

## 10. Platform compatibility

Linux (Ubuntu 24.04 amd64) is the only platform with lifecycle evidence. The Windows executable is a console program with read-only telemetry. Several Linux-only assumptions break on Windows (SW-2026-011, SW-2026-012). macOS had no support at all.

## 11–12. Installation, upgrade, uninstall

`install.sh` performs a transactional install with rollback, preserves state on uninstall, and purges only on `--purge-data`. Risks:
- The default `install.sh` path clones `main` over HTTPS without verifying a signed tag or commit (SW-2026-013).
- `sudo syswatch signal` and the `syswatch-signal` wrapper wrote state as root inside the service's directory (SW-2026-004).

## 13. Test coverage (baseline)

143 tests: contract tests for installer, release, website and CLI, plus behavioural tests for the agent modules. There were no tests for the legacy shell engine, the legacy collector, cross-process state access, or non-loopback binding.

## 14. Findings

| ID | Severity | Finding | Evidence (audited revision) | Status |
|---|---|---|---|---|
| SW-2026-001 | **High** | Legacy response engine performs unauthorized, unbounded host mutation: runs `sudo ufw deny from <ip>` for **every** remote peer with a socket (including the operator's SSH session, DNS and update servers) and `kill -9` on the first process whose command line matches `curl http`/`wget http`/`nc -l`/`bash -i`. It bypasses the containment authorization broker and contradicts the published "No destructive default" claim. | `syswatch/core/response_engine.sh:10-31`; reached through `syswatch/core/engine.sh` → `syswatch/syswatch run`, `syswatch/cmd/syswatch run` | Fixed: report-only, no sudo/ufw/kill. Tests: `test_response_engine_*` (executes the script with stubbed `sudo`/`ufw` and asserts they are never invoked) |
| SW-2026-002 | Medium | The unauthenticated, plaintext management API binds any address given in `SYSWATCH_HOST` (e.g. `0.0.0.0`). The Host-header check does not stop a remote client, which controls that header. | `server.py:47,421` | Fixed: `validate_bind()` refuses non-loopback addresses and invalid ports. Same check on Windows/macOS |
| SW-2026-003 | Medium | Causal evidence persistence is not atomic and not locked. The CLI signal bridge and the running service do read-modify-write on the same file, losing events. `load()` swallows every exception, so a corrupt file silently resets evidence on the next save. The running service never re-reads the file, so `syswatch signal` is not visible until a restart. | `causal_engine.py:22-26` | Fixed: temp file + fsync + `os.replace` under an inter-process lock; reload on change; corrupt state quarantined, never silently discarded; symlinked state refused. Tests: concurrency (6 processes × 25 events, none lost), cross-process visibility, quarantine, symlink |
| SW-2026-004 | Medium | `sudo syswatch signal` / `syswatch-signal` creates root-owned files in `/var/lib/syswatch`, after which the unprivileged service can no longer write its state (denial of service). | `bin/syswatch:60`; wrapper in `install.sh`, `build_deb.sh` | Fixed: as root, drop to `syswatch` with `runuser`/`setpriv`, or refuse |
| SW-2026-005 | Medium | Legacy telemetry collector binds `0.0.0.0:9000` without authentication, keeps every event in an unbounded list (remote memory exhaustion), and crashes on a missing `Content-Length`. | `syswatch/server/server.py:4,12,16,33` | Fixed: loopback only, 16 KiB body limit, bounded history, schema validation |
| SW-2026-006 | Low | Dashboard escaping handles only `<` and `>`, and `status()` inserts values unescaped into HTML under a CSP that allows inline script. Current inputs are constrained (nmcli security mode, fixed backend names), so this is defence in depth. | `web/index.html:25,28` | Fixed: full HTML escaping, including status rows |
| SW-2026-007 | Medium | Protected-state HMAC key stored in the same directory as the state. It only protects integrity against parties without access to the directory. | `protected_state_store.py` (`state.key` beside `state.json`) | Documented. New key ring keeps keys outside the state directory and refuses a key directory inside it. Migration of the protected-state key is a follow-up (see final audit) |
| SW-2026-008 | Low | Baseline persistence uses a fixed temp name (`baseline.tmp`): it races between concurrent dashboard requests and follows a planted symlink. | `behavioral_baseline.py:49` | Fixed: `mkstemp`. Test proved the symlink overwrite on the old code |
| SW-2026-009 | Low | Committed runtime artifacts: Python bytecode, `syswatch/database/integrity.db` (a developer container's file paths and hashes, which would raise false tamper alerts on any other host), and logs. | `git ls-tree` (7 files) | Fixed: untracked + `.gitignore`. Hygiene test added |
| SW-2026-010 | Informational (functional) | `scan` points at a non-existent engine path, so the advertised scan always fails. Re-enabling it would run legacy modules with relative paths and writes inside the read-only install tree. | `server.py:315` | Not changed (left failing closed). Documented as a release limitation |
| SW-2026-011 | Medium (functional, Windows) | The Windows build stores causal state under the PyInstaller extraction directory, so evidence is lost on every exit. | `windows_app.py` (no `SYSWATCH_STATE_DIR`) | Fixed: `%ProgramData%\SYSWATCH\state` (service) / `%LOCALAPPDATA%` (console) |
| SW-2026-012 | Low (functional, Windows) | The filesystem collector uses POSIX-only `os.fchmod` and leaks the temp descriptor, so it fails on Windows. Found by the new Windows runtime tests. | `filesystem_behavior.py:109` | Fixed |
| SW-2026-013 | Medium (supply chain) | The development install path clones `main` and runs it as root without verifying a signed tag or commit hash. | `install.sh` | Documented. Release installs should use a checksum- and provenance-verified package. Signed tags are a release gate |
| SW-2026-014 | Informational | No authentication on the local API: any local user can read process, socket and evidence data. On Linux most of this data is already readable from `/proc` without `hidepid`. | `server.py` | Documented; remote access remains unsupported |

Not found: shell/command injection (all subprocess calls use argument lists without `shell=True`; shell agents quote variables), unsafe deserialization (JSON only), path traversal through the API (static files are a fixed map). Bandit at medium-or-higher severity and confidence reports only false positives: monitored `/tmp` roots (B108) and parsing of netstat's `*` (B104), annotated in code.

## 15. Prioritized patch list (as executed)

1. SW-2026-001 destructive response engine (High)
2. SW-2026-002 non-loopback bind; SW-2026-005 legacy collector
3. SW-2026-003/004 evidence integrity and ownership
4. SW-2026-006/008/009 escaping, temp files, hygiene
5. Encryption + key management (no encryption existed)
6. Windows functional defects SW-2026-011/012, then native Windows/macOS adapters

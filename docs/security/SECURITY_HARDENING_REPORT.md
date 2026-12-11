# Security Hardening Report

Branch `audit/security-crypto-platforms`, based on `main@fcc3156`. Finding IDs refer to [SYSWATCH_FULL_REPOSITORY_AUDIT.md](../audit/SYSWATCH_FULL_REPOSITORY_AUDIT.md).

## Fixes

| Finding | Change | Files | Tests |
|---|---|---|---|
| SW-2026-001 (High) | Legacy response engine converted to report-only; no `sudo`, `ufw`, `iptables`, `nft` or `kill` | `syswatch/core/response_engine.sh` | Executes the script with stubbed privileged tools and fails if any is invoked; static scan of non-comment lines |
| SW-2026-002 | `validate_bind()` refuses non-loopback hosts and invalid ports, on Linux, Windows and macOS entrypoints | `syswatch/api/server.py`, `windows_app.py`, `macos_app.py` | Parametrized accept/refuse; a real process started with `SYSWATCH_HOST=0.0.0.0` exits non-zero; the Windows lifecycle checks that the listener address is 127.0.0.1 |
| SW-2026-003 | Atomic, fsync'd, inter-process-locked persistence; reload on external change; corrupt state quarantined (`*.corrupt-<ts>`); symlinked state refused; signal type `[a-z0-9_]{1,64}`; details stripped of control characters and limited to 512 chars; PID/port bounded | `syswatch/agent/causal_engine.py` | 6 writer processes × 25 events with no loss; cross-process visibility; quarantine; symlink; ANSI/newline injection |
| SW-2026-004 | Root invocations of the signal bridge drop to `syswatch` (`runuser`/`setpriv`) or refuse | `bin/syswatch`, `install.sh`, `packaging/build_deb.sh` | Contract test |
| SW-2026-005 | Legacy collector: loopback-only, `Content-Length` required, 16 KiB limit, bounded deque, schema validation | `syswatch/server/server.py` | Live HTTP tests: 411/413/400 and bounded history |
| SW-2026-006 | Full HTML escaping (`& < > " '`) including status rows | `web/index.html` | Static contract |
| SW-2026-008 | `mkstemp` in place of a fixed `.tmp` name | `syswatch/agent/behavioral_baseline.py` | Planted-symlink test (fails on the old code) |
| SW-2026-009 | Untracked bytecode, a developer integrity DB and logs; `.gitignore` | — | `git ls-files` hygiene test |
| SW-2026-011/012 | Windows state directory; POSIX-only `fchmod` guarded | `platform_runtime.py`, `filesystem_behavior.py` | Windows runtime tests on `windows-2025` |
| Fail-closed agent state | If the causal engine cannot load (e.g. encrypted state without a key), `/api/agent` returns `UNKNOWN` with an `error` field and never writes an empty state | `server.py` | State-encryption tests; macOS upgrade test (daemon without key refuses, then recovers) |

## Required-control status

| Control | Status |
|---|---|
| Least-privilege execution | Linux `syswatch` (systemd sandbox); Windows `LocalService` + per-service SID + only `SeChangeNotifyPrivilege`; macOS `_syswatch` |
| Explicit filesystem permissions | Linux 0750 state; key dirs 0700 or root:group 2750 with 0640 files; Windows ACL (SYSTEM/Admins/service SID only); macOS 0750/2750 |
| Secure temp files / atomic updates | `mkstemp` + `os.replace` everywhere state is written; keys are published with non-replacing `link` |
| Input validation | Signal types, details, collector payloads, envelope/backup/bundle parsers, key ids (path-traversal-safe) |
| Safe subprocess execution | Argument lists only, no `shell=True`; secrets passed to `security` on stdin |
| Loopback-only API | Enforced in code |
| Authentication for remote management | Remote management **unsupported**; binding is refused instead |
| Local API authentication | Opt-in bearer token (`SYSWATCH_API_TOKEN_FILE`, `syswatch token create`); tested in unit tests, on real systemd and in three browser engines |
| Secure error handling | Crypto errors never include key material; the CLI reports errors without tracebacks (tested) |
| Audit logging | Windows event log (service start/stop) + rotating service log; macOS daemon log; Linux journald. A tamper-evident audit trail is **not** implemented |
| Configuration validation | Port/host, encryption mode, key backend, DPAPI scope, key dir ≠ state dir |
| Secure install/upgrade | Windows installer exit code reflects health; upgrade keeps identity/env/state; macOS preinstall stops, postinstall verifies health |
| Safe uninstall/purge | Preserve by default on all platforms; purge is explicit |

## Not changed (deliberately)

- The `scan` path remains broken and fail-closed (SW-2026-010); re-enabling the legacy shell engine needs its own review.
- `protected_state_store` (used only by tests and the native build list, not by the running service) can now keep its HMAC key in a separate `key_directory` (SW-2026-007). The default stays co-located for compatibility.
- Linux service packaging is unchanged (rule: keep the Linux install behaviour intact).

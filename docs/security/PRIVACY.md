# Privacy and data handling

SYSWATCH is local-first. This page states exactly what it collects, where it goes, and how to run
it so that **nothing is written to disk**.

## What leaves the machine: nothing

- The monitoring agent makes **no outbound network connections**. It reads local sources
  (`/proc`, `/sys`, `ss`/`netstat`, firewall/SSH config) and never sends them anywhere.
- The dashboard/API binds **loopback only** (`127.0.0.1:8080`). A non-loopback bind is refused at
  startup. There is no cloud account, no telemetry, no "phone home."
- `network_intelligence` classifies observed endpoints using **local** IP semantics only; it does
  **not** perform outbound reputation lookups.

You can confirm the egress claim yourself: `/api/crypto` reports
`"network_egress": "none (loopback-only; agent makes no outbound connections)"`.

## What is stored on disk (default mode)

By default SYSWATCH keeps a small, bounded evidence file (`agent_state.json`) so that detected
activity survives a restart. It contains normalized signals (type, timestamp, short sanitized
detail, severity) — not file contents, not keystrokes, not packet payloads. It is owner/group
restricted, and can be encrypted at rest with AES-256-GCM (see `KEY_MANAGEMENT.md`).

## Ephemeral mode: no data saved at all

Set `SYSWATCH_STATE_EPHEMERAL=1` and SYSWATCH keeps everything **in memory only** — it never reads,
creates, or writes any state file, lock file, or temp file. Correlation still works for the current
session; nothing persists across a restart.

```bash
# Linux service: sudo systemctl edit syswatch  ->  [Service]  Environment=SYSWATCH_STATE_EPHEMERAL=1
# Windows service: add SYSWATCH_STATE_EPHEMERAL=1 to HKLM\SYSTEM\CurrentControlSet\Services\SYSWATCH\Environment
# macOS daemon: add it to EnvironmentVariables in com.syswatch.agent.plist
# One-off run: SYSWATCH_STATE_EPHEMERAL=1 syswatch demo
```

In ephemeral mode `/api/crypto` reports `"state_persistence": "ephemeral (memory only)"`.
This is verified by tests that assert no file of any kind is created on disk.

## Integrity and tampering — what is and isn't true

SYSWATCH ships a signed integrity manifest and checks it at startup: if a protected file was changed
after signing, the service **refuses to start** (override only with the explicit
`SYSWATCH_ALLOW_TAMPER=1`). Licensing and the manifest use Ed25519 signatures.

Being honest about the limit: this makes tampering **detectable and blocked at startup**. It does
**not** make the software impossible to modify. Anyone with administrator/root on a machine can
change any program on it — that is true of all client-side software. SYSWATCH's goal is to make
such changes obvious and to fail closed, not to claim it cannot be altered.

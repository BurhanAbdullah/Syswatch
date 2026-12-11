# SYSWATCH GUARD — Initial Reliability Status

**Status:** Partial implementation on the development branch. This report is not a certification or release-readiness claim.

## Implemented in this change

- A read-only `syswatch doctor` diagnostic module.
- Human-readable and JSON output.
- Application root, state-directory, permissions, disk, runtime, OpenSSL provider, collector-presence and service-state checks.
- Optional loopback health probe using `--check-api`.
- Explicit report output with atomic replacement and owner-only file permissions.
- Tests for read-only behavior, missing/invalid state, report permissions and honest limitations.

## Existing protections observed on main before this change

- Protected-state integrity verification and corruption tests.
- Bounded state payload handling.
- Atomic replacement failure-preservation tests.
- Installer first-install and failed-upgrade rollback tests.
- Least-privilege systemd service checks.
- Debian package install/upgrade/purge lifecycle tests.
- Pinned GitHub Actions and supply-chain validation.

## Not yet implemented or not independently verified

- Complete schema validation and versioned configuration migrations.
- Backup/restore of all operational state and cryptographic verification of backups.
- General secure updater with signed metadata, rollback and anti-downgrade controls.
- Cross-platform Windows/macOS watchdog and recovery behavior.
- Full failure isolation for every optional intelligence module.
- Complete security regression catalogue and fuzzing coverage.
- Independent security audit.
- Windows/macOS installer and lifecycle validation.

## Important data-retention finding

The existing standalone uninstall script and Debian package purge path remove `/var/lib/syswatch`. That is destructive to local state. The reliability patch must change the default uninstall behavior to preserve state and require an explicit opt-in for data deletion. Package lifecycle tests must be updated to assert this behavior and clean their disposable test state explicitly.

## Running diagnostics

```bash
syswatch doctor
syswatch doctor --json
syswatch doctor --check-api
syswatch doctor --json --output ./syswatch-doctor.json
```

A non-zero exit code indicates degraded/critical or unverified conditions; inspect the individual checks. The doctor is best-effort and does not prove that an endpoint is secure.

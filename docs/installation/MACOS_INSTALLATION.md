# macOS Installation (preview, unsigned, not notarized)

**Status:** preview build for **Apple Silicon (arm64), macOS 13+**. Validated in CI on GitHub-hosted **macOS 15 arm64** VMs (`macos-15`) by `tests/macos/lifecycle.sh`. **Not signed with a Developer ID and not notarized.** macOS 13/14 and Intel Macs have not been validated. **Intel (x86_64): experimental.** pyca/cryptography 51.0.1 publishes no macOS x86_64 wheel, so CI builds it from the hash-pinned source release against Homebrew OpenSSL 3.5 on a `macos-15-intel` VM. That build passes the crypto/adapter tests and the full 16-check package lifecycle. It is still experimental: PEP 517 build tooling is not hash-pinned, the bundled OpenSSL comes from Homebrew, and the package requires the build host's macOS major version (15) or newer.

## What gets installed

| Item | Location |
|---|---|
| Program (PyInstaller bundle) | `/Library/Application Support/SYSWATCH/app/`, linked as `/usr/local/bin/syswatch` |
| LaunchDaemon | `/Library/LaunchDaemons/com.syswatch.agent.plist`: runs `syswatch daemon` as the hidden, non-login `_syswatch` account (uid/gid 400–499, shell `/usr/bin/false`), `KeepAlive` on crash, umask 077 |
| State, logs | `/Library/Application Support/SYSWATCH/{state,logs}` (0750 `_syswatch`) |
| Keys | `/Library/Application Support/SYSWATCH/keys` (2750 `root:_syswatch`) |
| Dashboard | `http://127.0.0.1:8080` (loopback only) |

SYSWATCH does not use or request Endpoint Security entitlements, Full Disk Access, Location Services, or kernel extensions, and does not bypass SIP, Gatekeeper or TCC. Wi-Fi security is reported as `NOT_ASSESSED` because macOS 14+ requires Location Services authorization for it.

## Install

1. Download `SYSWATCH-macOS-arm64.pkg` and `SHA256SUMS.txt`; verify with `shasum -a 256 SYSWATCH-macOS-arm64.pkg`.
2. Because the package is unsigned, Gatekeeper blocks double-clicking it. After verifying the checksum, install from Terminal: `sudo installer -pkg SYSWATCH-macOS-arm64.pkg -target /`.
3. The postinstall script creates `_syswatch`, sets permissions, loads the daemon and waits up to 60 s for `/api/health`. The installer fails if the daemon does not become healthy.

## Operate

```bash
sudo launchctl kickstart -k system/com.syswatch.agent      # restart
sudo launchctl bootout system/com.syswatch.agent           # stop
sudo launchctl bootstrap system /Library/LaunchDaemons/com.syswatch.agent.plist   # start
syswatch version; syswatch crypto status
tail -f "/Library/Application Support/SYSWATCH/logs/syswatch.log"
```

Monitoring on macOS (read-only, unprivileged): CPU (`top`), memory (`vm_stat`, `sysctl`), processes (`ps`), sockets (`netstat`), interfaces (`netstat -ibn`), Application Firewall state (`socketfilterfw`), SSH configuration, and filesystem changes in `/private/tmp` and `/private/var/tmp`. Not available: Endpoint Security events, the unified log, and the Linux scan engine.

## Upgrade

Install a newer package. `preinstall` stops the daemon; state and keys are kept. **The plist is replaced.** Re-apply any custom `EnvironmentVariables` (for example `SYSWATCH_STATE_ENCRYPTION`); until you do, the daemon refuses to read encrypted state rather than overwrite it.

## Uninstall

```bash
sudo "/Library/Application Support/SYSWATCH/uninstall.sh"               # keeps state, keys, logs and the _syswatch account
sudo "/Library/Application Support/SYSWATCH/uninstall.sh" --purge-data  # also deletes them (irreversible)
```

## Signing and notarization gate

Public distribution requires a Developer ID Installer certificate (`productsign`), notarization (`xcrun notarytool submit --wait`) and stapling (`xcrun stapler staple`). These need Apple Developer Program credentials, which are not configured in this repository, so none of these steps have been performed. No package is described as signed or notarized.

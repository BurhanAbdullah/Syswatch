# Windows Installation (preview, unsigned)

**Status:** preview build. Validated in CI on GitHub-hosted **Windows Server 2025 x64** VMs (`windows-2025`) by `tests/windows/lifecycle.ps1`. **Not code-signed.** Windows 10/11 x64 is the target. Windows 10/11 desktop editions and Windows ARM64 have **not** been validated.

## What gets installed

| Item | Location |
|---|---|
| Program (PyInstaller one-folder bundle, bundled Python + pyca/cryptography) | `C:\Program Files\SYSWATCH\` |
| Service | `SYSWATCH` ("SYSWATCH Host Security Monitor"): automatic start, `NT AUTHORITY\LocalService`, per-service SID `NT SERVICE\SYSWATCH`, only `SeChangeNotifyPrivilege`; restarts after a crash (5 s / 10 s / 30 s) |
| State, logs, keys | `C:\ProgramData\SYSWATCH\{state,logs,keys}`. ACL: SYSTEM and Administrators full; the service SID can modify only `state` and `logs` and read `keys`; no access for Users/Everyone |
| Event log | Application log, source `SYSWATCH` (start/stop) |
| Dashboard | `http://127.0.0.1:8080` (loopback only; any other bind address is refused) |

## Install

1. Download `SYSWATCH-Setup-x64.exe` and `SHA256SUMS.txt` from the same CI run or release.
2. Verify the checksum: `Get-FileHash .\SYSWATCH-Setup-x64.exe -Algorithm SHA256` must match.
3. Because the installer is unsigned, SmartScreen will warn ("Unknown publisher"). Install only if the checksum matches a build you trust.
4. Run it (Administrator rights are required to register a service). Unattended install: `SYSWATCH-Setup-x64.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG=install.log`. Exit code `10` means the files were copied but the service failed its health check; see `C:\ProgramData\SYSWATCH\logs\install.log`.

The installer starts the service and waits up to 60 s for `http://127.0.0.1:8080/api/health`.

After a successful interactive install it **opens the dashboard automatically**, and it creates a **Start Menu** shortcut (“SYSWATCH Dashboard”) plus an optional desktop shortcut. SYSWATCH runs as a background service, so the dashboard is a browser view of it — closing the browser does not stop monitoring; the service keeps running and restarts at boot. Reopen it any time from the Start Menu shortcut or at `http://127.0.0.1:8080`.

> Note: the **Scan** button is not functional on Windows yet — the scan engine is currently Linux-only, so it reports “unavailable” on Windows. Live monitoring, network/firewall posture, processes and encryption all work.

## Operate

```powershell
Get-Service SYSWATCH; Restart-Service SYSWATCH; Stop-Service SYSWATCH; Start-Service SYSWATCH
& "$env:ProgramFiles\SYSWATCH\syswatch.exe" version
& "$env:ProgramFiles\SYSWATCH\syswatch.exe" signal new_port "Port 2222 opened"   # from an elevated prompt
& "$env:ProgramFiles\SYSWATCH\syswatch.exe" crypto status
```

Monitoring on Windows (all read-only, no elevation): CPU and memory (`GlobalMemoryStatusEx`), processes with parent PIDs (CIM `Win32_Process`), TCP/UDP sockets (`netstat -ano`), DNS servers (`ipconfig /all`), filesystem changes in `%SystemRoot%\Temp` and the all-users Startup folder, Windows Defender Firewall profile state, and Wi-Fi security (`netsh wlan`). Not available: ETW kernel events, other users' process owners, and the Linux shell scan engine (`/api/scan` reports `UNAVAILABLE`).

## Encryption

See [KEY_MANAGEMENT.md](../security/KEY_MANAGEMENT.md). Keys use machine-scope DPAPI under `C:\ProgramData\SYSWATCH\keys`. To encrypt state at rest, add `SYSWATCH_STATE_ENCRYPTION=aes-256-gcm` to the multi-string value `HKLM\SYSTEM\CurrentControlSet\Services\SYSWATCH\Environment` and restart the service. Upgrades preserve this setting.

## Upgrade

Run a newer `SYSWATCH-Setup-x64.exe`. The installer stops the service, replaces the files, keeps the service identity, environment, keys and state, and restarts and health-checks it.

## Uninstall

*Settings → Apps → SYSWATCH → Uninstall*, or `"C:\Program Files\SYSWATCH\unins000.exe" /VERYSILENT`. The service and program files are removed. **`C:\ProgramData\SYSWATCH` (state, keys, logs) is preserved.**

To also delete all local data (irreversible; back up evidence and keys first):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\SYSWATCH\scripts\service.ps1" -Action Purge
```

## Portable ZIP

`SYSWATCH-Windows-x64.zip` contains the same bundle without a service. Run **`Open-SYSWATCH.cmd`** to start it and open the dashboard, or run `syswatch.exe` directly for a console dashboard. State goes to `%LOCALAPPDATA%\SYSWATCH\state`.

## Known limitations

Unsigned (SmartScreen warning); Windows ARM64 not built; validated on Server 2025 VMs only; no remote management; "recovery after reboot" was not tested (CI VMs cannot reboot mid-job), though start type is Automatic and SCM crash recovery is tested.

# Getting Started with SYSWATCH

SYSWATCH is a local-first endpoint security monitor. It watches one computer, correlates
security signals into attack-stage "chains," and shows everything on a private dashboard at
`http://127.0.0.1:8080`. Nothing leaves the machine, and the dashboard is reachable only from
that machine.

What it is, in one honest sentence: a least-privilege, read-only host monitor with authenticated
encryption (AES-256-GCM) and post-quantum-ready key exchange (ML-KEM-768 + X25519). It is **not**
antivirus, **not** an EDR agent, and makes no claim of being unbreakable or quantum-proof.

## 1. Pick your platform

| Platform | Install file | Status |
|---|---|---|
| Windows 10/11 x64 | `SYSWATCH-Setup-x64.exe` | Preview (unsigned) |
| macOS 13+ (Apple Silicon) | `SYSWATCH-macOS-arm64.pkg` | Preview (unsigned, not notarized) |
| Ubuntu 24.04 (amd64) | `syswatch_<version>_amd64.deb` or `sudo ./install.sh` | Supported target |

Download from the project's **GitHub Releases** page. Until a signed release exists, builds are
clearly labelled *preview* and are unsigned.

## 2. Verify before you install (always)

Because preview builds are unsigned, the checksum is how you confirm the file is the real one.

**Windows (PowerShell):**
```powershell
Get-FileHash .\SYSWATCH-Setup-x64.exe -Algorithm SHA256
```
**macOS / Linux:**
```bash
shasum -a 256 SYSWATCH-macOS-arm64.pkg      # macOS
sha256sum syswatch_*.deb                     # Linux
```
Compare the result against `SHA256SUMS.txt` published with the release. If it does not match,
do not install it.

## 3. Install

- **Windows:** run the installer. SmartScreen will warn ("Unknown publisher") because it is
  unsigned — only continue if the checksum matched. Click **More info -> Run anyway**, then **Yes**
  at the admin prompt. It installs a background service (`SYSWATCH`) that runs as the low-privilege
  `LocalService` account and starts automatically.
- **macOS:** `sudo installer -pkg SYSWATCH-macOS-arm64.pkg -target /`. Gatekeeper blocks a
  double-click because it is unsigned, so install from Terminal after checking the checksum.
- **Linux (Ubuntu 24.04):** `sudo apt install ./syswatch_<version>_amd64.deb`, or from source:
  `git clone ... && cd Syswatch && sudo ./install.sh`.

## 4. Open the dashboard

Open `http://127.0.0.1:8080` in a browser on the same machine. You will see live CPU/memory/disk,
network interfaces, listening ports, firewall/SSH posture, process lineage, and any detected
attack chains.

## 5. Everyday commands

```
syswatch status      # service state
syswatch health      # one-line health check
syswatch dashboard   # print the local URL
syswatch scan        # run the safe, read-only scan  (Linux)
syswatch logs        # recent service logs           (Linux)
syswatch doctor      # read-only diagnostics
```
On Windows run `& "$env:ProgramFiles\SYSWATCH\syswatch.exe" <command>`; on macOS just `syswatch <command>`.

## 6. Turn on encryption (optional)

SYSWATCH can encrypt its stored evidence at rest and manage keys for you:
```
syswatch crypto keys create     # create an encryption key (DPAPI on Windows, Keychain/file on macOS/Linux)
syswatch crypto selftest        # verify AES-256-GCM + post-quantum operations
```
See `docs/security/KEY_MANAGEMENT.md` for enabling at-rest encryption of the service's state.

## 6.5 Run it with no data saved (optional)

SYSWATCH never sends anything off the machine (the agent makes no outbound connections; the
dashboard is loopback-only). If you also want it to write **nothing to disk**, run it in
ephemeral mode:

```
SYSWATCH_STATE_EPHEMERAL=1   # set in the service environment, or for a one-off run
```

Everything then stays in memory for the current session only. See `docs/security/PRIVACY.md`.

## 7. Turn on the dashboard login (shared computers)

By default the dashboard has no login (it is loopback-only). On a multi-user machine you can require a token:
```
syswatch token create api.token
# then set SYSWATCH_API_TOKEN_FILE=<path to api.token> for the service and restart it
```
The dashboard will ask for the token once per browser session.

## 8. Uninstall

- **Windows:** Settings -> Apps -> SYSWATCH -> Uninstall. Your evidence/keys in
  `C:\ProgramData\SYSWATCH` are preserved unless you run the purge step.
- **macOS:** `sudo "/Library/Application Support/SYSWATCH/uninstall.sh"` (add `--purge-data` to delete data).
- **Linux:** `sudo syswatch uninstall` (add `--purge-data` to delete `/var/lib/syswatch`).

## What SYSWATCH does not claim

- It is not "unbreakable," "quantum-proof," or immune to spyware that attacks the operating system itself.
- It is **quantum-*resistant*** — it uses NIST post-quantum algorithms (ML-KEM, ML-DSA) for key
  exchange and signatures, which is the honest, defensible claim.
- Anyone with full control of a machine can inspect any software on it, SYSWATCH included. Integrity
  checks make tampering detectable; they do not make the code secret.

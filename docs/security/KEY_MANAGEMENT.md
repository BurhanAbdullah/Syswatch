# Key Management

## Lifecycle

| Operation | Command | Effect |
|---|---|---|
| Create | `syswatch crypto keys create` | 32 random bytes (OS CSPRNG) under a random 128-bit id; becomes the active encryption key |
| Identify | `syswatch crypto keys list` / `syswatch crypto status` | Metadata only: id, kind, algorithm, status, timestamps. Material is never printed |
| Rotate | `syswatch crypto keys rotate [--kind aead\|xwing\|ed25519\|mldsa65]` | New active key. The previous key becomes **retired** (decrypt-only), so historical evidence stays readable |
| Revoke | `syswatch crypto keys revoke <kid>` | Key refused for any use. Material is kept, so the revocation can be reversed via backup restore |
| Destroy | `syswatch crypto keys revoke <kid> --destroy` | Revokes and deletes the material (file overwritten before unlink). **Data encrypted under it becomes unrecoverable** unless a backup exists |
| Back up / recover | `syswatch crypto backup export|import <file>` | scrypt-wrapped; see ENCRYPTION_ARCHITECTURE.md |
| Health | `syswatch crypto selftest` | Round trip, tamper rejection and context binding with the active key, plus X-Wing and composite-signature checks |
| Rotation due | `status` → `rotation_due` | True when the active key is older than 90 days |

Keys are never derived from usernames, hostnames, serial numbers or passwords. A password is used only to wrap backups.

## Metadata integrity

`keyring.json` carries a SHA-256 checksum over its canonical content. Corruption, truncation, an unexpected backend name or an invalid entry make every operation fail closed with "restore from backup". The checksum detects corruption. It does **not** authenticate against someone who can already write the key directory, because that person controls the keys anyway.

Writers take an exclusive lock and use atomic replacement. An interrupted write (simulated power loss) leaves the previous metadata intact (tested).

## Backends

| Backend | Default on | Material storage | Protection |
|---|---|---|---|
| `file` | Linux; macOS daemon | `<keydir>/material/<kid>.key` | Owner-only 0600 in a 0700 directory, **or** root-owned 2750/0640 with `SYSWATCH_KEY_GROUP_READABLE=1`, so the service group can read but never replace keys. World-accessible files, group/world-writable directories, foreign owners and symlinks are refused |
| `dpapi` | Windows | `<keydir>\material\<kid>.dpapi` | `CryptProtectData` with application entropy. **Machine scope** by default, so the blob is useless off this machine. Combined with an ACL on `%ProgramData%\SYSWATCH` that grants only SYSTEM, Administrators and `NT SERVICE\SYSWATCH` (read). `SYSWATCH_DPAPI_SCOPE=user` binds keys to one account |
| `keychain` | macOS interactive users | Generic-password items, service `com.syswatch.keystore`, account = key id | Keychain Services via `/usr/bin/security`. Secrets are passed on **stdin** (`security -i`), never in a process's argument list. `SYSWATCH_KEYCHAIN` selects a specific keychain |

### Why the macOS daemon does not use the Keychain

The LaunchDaemon runs as the hidden, non-login `_syswatch` account, which has no unlocked login keychain. Reading the System keychain would require running as root. The daemon therefore reads root-owned, group-readable key files in `/Library/Application Support/SYSWATCH/keys` (2750 `root:_syswatch`, files 0640). These are protected at rest by FileVault where enabled. The Keychain backend is validated on a real macOS runner for interactive use.

## Default locations

| Platform | Key directory | Must differ from |
|---|---|---|
| Linux (root) | `/etc/syswatch/keys` | `/var/lib/syswatch` |
| Linux (user) | `$XDG_CONFIG_HOME/syswatch/keys` | `$XDG_STATE_HOME/syswatch` |
| Windows | `%ProgramData%\SYSWATCH\keys` | `%ProgramData%\SYSWATCH\state` |
| macOS daemon | `/Library/Application Support/SYSWATCH/keys` | `.../SYSWATCH/state` |

`SYSWATCH_KEY_DIR` overrides the location. State encryption refuses a key directory inside the state directory.

## Administration examples

Linux service: `sudo scripts/linux_crypto.sh enable --state-encryption` creates `/etc/syswatch/keys` (root:syswatch 2750) and the first key. Linux CLI-only use from a venv:

```bash
python3 -m venv ~/.venvs/syswatch-crypto
~/.venvs/syswatch-crypto/bin/pip install --require-hashes -r requirements-crypto.txt
~/.venvs/syswatch-crypto/bin/python syswatch/api/cli.py crypto keys create
```

Windows (elevated PowerShell):

```powershell
$env:SYSWATCH_KEY_DIR = "$env:ProgramData\SYSWATCH\keys"
& "$env:ProgramFiles\SYSWATCH\syswatch.exe" crypto keys create
& "$env:ProgramFiles\SYSWATCH\syswatch.exe" crypto selftest
```

macOS (daemon keys):

```bash
sudo env SYSWATCH_KEY_DIR="/Library/Application Support/SYSWATCH/keys" SYSWATCH_KEY_BACKEND=file \
  SYSWATCH_KEY_GROUP_READABLE=1 syswatch crypto keys create
```

To enable state encryption for the service, set `SYSWATCH_STATE_ENCRYPTION=aes-256-gcm`. On Windows, add it to the service's `Environment` value; the installer preserves it across upgrades. On macOS, add it to the LaunchDaemon plist's `EnvironmentVariables` and **re-apply it after every upgrade**, because the package replaces the plist. Without it, the daemon refuses to read the encrypted state, so it fails closed and doesn't lose data.

## Recovery runbook

1. `syswatch crypto status` → if the key ring is corrupt, stop the service.
2. Move the damaged key directory aside (do not delete it).
3. `syswatch crypto backup import <backup>` into an empty key directory.
4. `syswatch crypto selftest`, then start the service. `/api/agent` must show events, not `UNKNOWN`.

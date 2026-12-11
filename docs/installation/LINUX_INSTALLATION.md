# Linux Installation

Linux behaviour is unchanged by the cross-platform work. The validated target remains **Ubuntu 24.04 LTS amd64**: transactional `install.sh`, deterministic `.deb`, and the systemd service as the non-login `syswatch` user. Full details and release gates are in the [README](../../README.md) and [docs/go-live.md](../go-live.md).

```bash
# development install from a checked-out, reviewed commit
sudo ./install.sh
syswatch start | status | health | dashboard | logs | doctor --json
syswatch signal NEW-PORT "Port 2222 opened"     # as root, the bridge now drops to the syswatch account
sudo syswatch uninstall                          # keeps /var/lib/syswatch
sudo syswatch uninstall --purge-data             # also deletes state
```

**Supply-chain note:** `install.sh` clones `SYSWATCH_REF` (default `main`) over HTTPS and does not verify a signed tag or commit (audit finding SW-2026-013). For production, install a release `.deb` whose checksum and provenance you have verified.

## Optional cryptography tools on Linux

By default the service uses the system `/usr/bin/python3`, which on Ubuntu 24.04 cannot provide ML-KEM/ML-DSA (`python3-cryptography` is 41.x). You can opt in to a hash-pinned provider for the service:

```bash
sudo apt install python3-venv
sudo scripts/linux_crypto.sh enable --state-encryption   # venv in /opt/syswatch-crypto, keys in /etc/syswatch/keys
sudo scripts/linux_crypto.sh status
sudo scripts/linux_crypto.sh disable                     # keys kept; encrypted state then reads as UNKNOWN (fail closed)
```

This adds a systemd drop-in that swaps only the interpreter. The unit's sandbox, account and state directory are unchanged, and the `syswatch signal` bridge uses the same settings. It is validated on real systemd in CI (`tests/linux/crypto_service_lifecycle.sh`, 9 checks): encrypted evidence written by `sudo syswatch signal` and read by the service; survives restart; the service account cannot modify keys; disable fails closed; re-enable recovers; package removal deletes the drop-in and venv and keeps the keys. Network access to PyPI is required at enable time.

The `syswatch crypto` tools also work from any virtual environment:

```bash
python3 -m venv ~/.venvs/syswatch-crypto
~/.venvs/syswatch-crypto/bin/pip install --require-hashes -r requirements-crypto.txt
~/.venvs/syswatch-crypto/bin/python syswatch/api/cli.py crypto selftest
```

Use them to encrypt or seal exported reports and to manage keys. See [KEY_MANAGEMENT.md](../security/KEY_MANAGEMENT.md).

## API authentication (multi-user hosts)

```bash
sudo syswatch token create /etc/syswatch/api.token --group && sudo chgrp syswatch /etc/syswatch/api.token
sudo systemctl edit syswatch   # add: [Service]  Environment=SYSWATCH_API_TOKEN_FILE=/etc/syswatch/api.token
sudo systemctl restart syswatch
```

Once enabled, every `/api/*` route except `/api/health` requires `Authorization: Bearer <token>`, and the dashboard asks for the token once per browser session. A missing or unsafe token file (wrong permissions, too short) stops the service from starting, so it fails closed.

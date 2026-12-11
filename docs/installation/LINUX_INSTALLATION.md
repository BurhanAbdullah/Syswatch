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

The service uses the system `/usr/bin/python3`. On Ubuntu 24.04 that interpreter cannot provide ML-KEM/ML-DSA (`python3-cryptography` is 41.x), so **service-side state encryption is not available in the Linux package.** The `syswatch crypto` tools work from a virtual environment:

```bash
python3 -m venv ~/.venvs/syswatch-crypto
~/.venvs/syswatch-crypto/bin/pip install --require-hashes -r requirements-crypto.txt
~/.venvs/syswatch-crypto/bin/python syswatch/api/cli.py crypto selftest
```

Use them to encrypt or seal exported reports and to manage keys. See [KEY_MANAGEMENT.md](../security/KEY_MANAGEMENT.md).

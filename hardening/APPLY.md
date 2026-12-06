# How to apply the SYSWATCH hardening pack

This pack adds a practical commercial hardening layer to SYSWATCH. Every file
preserves its path, so you drop the pack over your repository root and the
files land where they belong. Nothing here overwrites your license or your
existing code behaviour by surprise. The three edited files are listed at the
end so you see exactly what changed.

## What you get

New files:

- `syswatch/licensing/` - offline signed license keys (community vs paid
  editions), with a vendored pure-Python Ed25519 so the runtime stays
  dependency-free.
- `syswatch/integrity/` - a signed hash manifest of your shipped files and a
  startup check that catches silent edits to the Bash engine.
- `hardening/` - the vendor tools: native build, key generation, license
  issuing, manifest signing, release signing and verification.
- `.github/workflows/hardening.yml` - CI that builds the native binary and runs
  every check on Ubuntu 24.04, pinned to the same action SHAs your repo already
  enforces.
- `tests/test_hardening.py` - 9 tests, including the Ed25519 vector
  cross-checked against libsodium.
- `docs/hardening.md` - what each layer does and does not do.
- `commercial/` - the Business Source License 1.1, filled in, plus the model
  writeup. Not applied until you choose to.

Edited files (wiring only):

- `bin/syswatch` - adds the `license` command.
- `syswatch/api/cli.py` - implements `license status|install|show`.
- `syswatch/api/server.py` - runs the startup checks and adds the
  `/api/integrity` and `/api/license` read-only endpoints.

## First-time vendor setup

Run these once on your own machine. Keep the generated keys off the repo.

```bash
# 1. License signing key (stays offline with you)
python3 hardening/license_tool.py keygen

# 2. Integrity signing key (store as a CI secret for releases)
python3 hardening/gen_manifest.py keygen
```

Both commands print the public key and write it into the shipped code. The
private seeds go to `hardening/keys/`, which is gitignored.

## Per-release steps

```bash
# build the native binary (hides the Python source)
hardening/build_native.sh --onefile

# sign the shipped-file manifest (protects the Bash scripts)
python3 hardening/gen_manifest.py build --build-id "v1.0.0"

# after the .deb is built, sign the release for offline verification
hardening/sign_release.sh dist/
```

Merge `hardening/release_signing_snippet.yml` into `release.yml` to do the
signing in CI with your stored key.

## Issuing a license to a customer

```bash
python3 hardening/license_tool.py issue \
  --customer "Acme Ltd" --edition pro \
  --features containment,prediction --days 365 \
  --out acme.license.key
```

The customer runs `sudo syswatch license install acme.license.key`, then
`syswatch license status`.

## Switching the license to BSL

Read `commercial/README.md`, then replace the root `LICENSE` with
`commercial/LICENSE-BSL-1.1.txt` and update the README license section. Do this
when you decide, not before.

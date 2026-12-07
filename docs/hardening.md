# SYSWATCH hardening

This document explains the commercial hardening layer added to SYSWATCH. It
describes what each part does, how you operate it, and what it does not do.
The honesty about limits is deliberate. It matches the project principle of
evidence over hype, and it protects you from selling a promise you cannot
keep.

## What hardening means here, and what it does not

No software that runs on someone else's machine is reverse engineering proof.
The person holding the binary controls it, so a skilled analyst with time and
the right tools will always learn how it works in the end. Anyone who sells
you "unbreakable" or "military grade" protection is selling a slogan.

The real goal is different and achievable. You raise the cost. You turn casual
copying and trivial source theft into slow, expensive, skilled work, and you
make every paid unlock a signed, deliberate act. That is what commercial
protection actually buys, and that is what this layer delivers.

Three layers work together.

1. Native compilation hides the Python source.
2. A signed integrity manifest protects the shell scripts that cannot be
   compiled.
3. Offline signed license keys gate the paid editions.

Signed releases sit underneath all of it so a user knows the download came
from you.

## Layer 1: native binary

The SYSWATCH intelligence runs in Python. Shipping `.py` files hands your
source to anyone who installs the product. The build script compiles that
Python to C and then to a stripped native executable with Nuitka, so the
shipped artifact holds machine code and no readable source.

Build it:

```bash
hardening/build_native.sh --onefile
```

The result lands in `dist/syswatch-server`. The CI job `hardening.yml` builds
this on every push and checks that the string `def do_GET` appears zero times
in the binary, which proves the source did not survive.

Limit to state plainly: the scan engine is Bash, and Bash does not compile. So
the native binary covers the Python layer only. The shell scripts need the
next layer.

## Layer 2: signed integrity manifest

The shell scripts in `syswatch/core` and `syswatch/modules` ship as readable
files. They are the easiest thing for an attacker to edit quietly on a host, a
one line change that turns your scanner into their tool. The integrity
manifest stops silent edits.

At release time the generator records the SHA-256 of every protected file and
signs the whole manifest with your build key:

```bash
python3 hardening/gen_manifest.py keygen          # once, provisions the key
python3 hardening/gen_manifest.py build --build-id "v1.0.0"
```

At startup the service re-hashes those files and checks the signature. A
changed script, a swapped file, or a missing file fails the check, and the
service refuses to start. An operator who made the change on purpose overrides
it with `SYSWATCH_ALLOW_TAMPER=1`.

Limit to state plainly: this is tamper evidence, not a lock. An attacker who
fully owns the host and rebuilds the product with their own key defeats it.
What it stops is quiet edits to a running install, which is the common real
attack, and it catches corruption too.

## Layer 3: offline license keys

A SYSWATCH license is a short signed token. You hold the private signing key.
Every installed copy carries only the public key and checks the token locally
with no network call, so licensing keeps working on an air-gapped host and you
run no license server.

The community edition needs no license and always runs, which keeps SYSWATCH
open for people to use. The paid editions unlock extra features only when a
valid, unexpired, signed license grants them.

Generate your signing key once, then issue licenses per customer:

```bash
python3 hardening/license_tool.py keygen
python3 hardening/license_tool.py issue \
    --customer "Acme Ltd" --edition pro \
    --features containment,prediction --days 365 \
    --out acme.license.key
```

The customer installs the key:

```bash
sudo syswatch license install acme.license.key
syswatch license status
```

A missing or expired key never stops the service. It drops to the community
edition and logs a clear line. A security monitor that blinds itself over a
license problem is worse than no monitor, so availability wins over
enforcement by design.

Limit to state plainly: every client side license check lives in code the
customer holds, so a determined pirate patches it out. The system stops casual
sharing and makes paid use a deliberate signed act. It is not copy protection
against a skilled, motivated attacker, and nothing that ships to a customer
ever is.

## Underneath: signed releases

The release workflow already builds reproducibly and attaches provenance. The
signing scripts add an offline GPG signature a user checks without trusting
GitHub.

You sign at release time:

```bash
hardening/sign_release.sh dist/
```

The user verifies before installing:

```bash
hardening/verify_release.sh <release-dir> syswatch-public-key.asc
```

Merge `hardening/release_signing_snippet.yml` into `release.yml` to sign in CI.
Publish your public key fingerprint on the site so users import it once.

## Keys and secrets

You hold two separate keys, and they stay off the repository and out of
releases.

- The license signing key issues customer licenses. Keep it offline on your
  own machine. If it leaks, anyone issues valid SYSWATCH licenses.
- The integrity key signs the build manifest. Store it as a CI secret and pass
  it to the generator with `--seed-hex` so it never touches disk in CI.

The `hardening/keys` directory and all `*.seed` files are gitignored. Treat a
leak of either key as a reason to rotate it and ship a new build.

## The honest sales line

You do not need the word unbreakable. Buyers of security tools distrust it on
sight. The stronger pitch is the one you can prove: reproducible builds,
signed releases a user verifies offline, compiled binaries, tamper evident
shell scripts, and signed offline licensing. Every one of those is checked in
CI on every push. That evidence earns more trust than any slogan, and an
independent third party security audit, already gate 8 on your roadmap, earns
the most of all.

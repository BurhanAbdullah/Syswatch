# SYSWATCH go-live checklist

Your repository is built to stay gated until a real release exists. The site is
validated but not deployed, and the Windows exe is built and tested but not
uploaded. This checklist covers the steps that flip SYSWATCH from gated to
usable by the public. Some need assets or decisions that only you can provide.

## What the hardening and website changes already did

- The Windows workflow now uploads `syswatch.exe` and its SHA-256 as a
  downloadable CI artifact, so you and testers can get a real exe from any
  workflow run.
- The Windows workflow signs the exe with Authenticode when you add a signing
  certificate, and warns in the log when you have not.
- The download page now reads your latest GitHub release and shows real
  download buttons for the `.deb`, the `.exe`, and the checksums. With no
  release, it shows nothing and keeps the honest gated message.

## Step 1: get a Windows code-signing certificate

This is the real blocker for "people can use the exe". An unsigned exe makes
Windows SmartScreen and most antivirus tools warn users, and many will refuse
to run it. A security product that trips antivirus on launch is dead on
arrival.

Buy an OV or EV code-signing certificate from a certificate authority. An EV
certificate clears SmartScreen reputation faster. Export it as a PFX, then add
two repository secrets:

- `WINDOWS_CODESIGN_PFX_BASE64` - the PFX file, base64 encoded
- `WINDOWS_CODESIGN_PASSWORD` - its password

The Windows workflow signs and timestamps the exe on the next run.

## Step 2: cut a real release

The release workflow already builds the Debian package reproducibly, checks its
checksum, runs the lifecycle gate, and attaches provenance. Tag a semantic
version on the exact commit you want to ship:

```bash
git tag v1.0.0
git push origin v1.0.0
```

Attach the signed Windows exe and its checksum to the same release, either by
hand from the CI artifact or by extending the release workflow to pull it in.

## Step 3: sign the release artifacts

Run the signing step so users verify downloads offline:

```bash
hardening/sign_release.sh dist/
```

Publish your GPG public key fingerprint on the site. Users import it once and
every future download verifies against it.

## Step 4: turn on the website deployment

Your Pages workflow blocks deployment on purpose until a release exists. When
you are ready to go live, add the standard GitHub Pages deploy steps
(`actions/configure-pages`, `actions/upload-pages-artifact`,
`actions/deploy-pages`) and remove the guard that currently fails when those
appear. The canonical site source is `docs/`.

The download page then shows the real buttons automatically, because it reads
the release you cut in step 2.

## Step 5: the honest claims

Keep the site saying what the evidence supports. You now have signed
reproducible builds, a signed Windows exe, tamper-evident shell scripts, and
offline licensing, all checked in CI. That is a strong, true story. The next
trust milestone is the independent third-party security audit on your roadmap.
Do not add "detects all threats" or "military grade" language. It is not true,
and security buyers distrust it.

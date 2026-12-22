# Code signing (removing the "unknown publisher" warning)

SYSWATCH preview installers are currently **unsigned**, so Windows SmartScreen
and macOS Gatekeeper show an "unknown/unverified publisher" warning. The only
real fix is a genuine code-signing certificate. This repo is already wired to
sign automatically once a certificate is configured — the steps below are the
one-time setup, and they can only be done by the repository **owner** (they
require identity verification that a tool cannot complete on your behalf).

Nothing here changes current releases until you finish the setup: the signing
workflow stays dormant until the `SIGNPATH_ORGANIZATION_ID` variable is set.

---

## Option A — Windows, free via SignPath Foundation (recommended)

[SignPath Foundation](https://signpath.org/) issues free code-signing
certificates to qualifying open-source projects and signs in the cloud (modern
certificates can no longer be exported as a `.pfx`, so signing happens on their
service via a GitHub Action — already wired in
`.github/workflows/sign-windows-release.yml`).

### 1. Apply
- Go to <https://signpath.org/> and apply for the Foundation (free OSS) plan
  for the `BurhanAbdullah/Syswatch` repository. Approval is manual and can take
  a little time.

### 2. Set up the project in SignPath
Once approved, in the SignPath web console:
- Create (or confirm) an **Organization** — note its **Organization ID** (a GUID).
- Create a **Project**; set its slug (e.g. `syswatch`).
- Add an **Artifact configuration** for a single Authenticode file (the `.exe`).
- Create a **Signing policy** (e.g. slug `release-signing`) bound to the
  Foundation certificate.
- Install the **SignPath GitHub App** on the repository so it can read the
  workflow artifact.
- Create an **API token** for CI.

### 3. Add the values to GitHub
In the repo: **Settings → Secrets and variables → Actions**.

Repository **variables** (not secret):
| Name | Value |
|------|-------|
| `SIGNPATH_ORGANIZATION_ID` | your Organization ID (GUID) |
| `SIGNPATH_PROJECT_SLUG` | your project slug, e.g. `syswatch` |
| `SIGNPATH_SIGNING_POLICY_SLUG` | your policy slug, e.g. `release-signing` |

Repository **secret**:
| Name | Value |
|------|-------|
| `SIGNPATH_API_TOKEN` | the SignPath CI API token |

Setting `SIGNPATH_ORGANIZATION_ID` is what "arms" the workflow.

### 4. How it runs
- On every **published release**, `sign-windows-release.yml` downloads the
  `SYSWATCH-Setup-x64.exe` asset, submits it to SignPath, waits for the signed
  file, replaces the release asset with the signed one, and refreshes its line
  in `SHA256SUMS.txt`.
- You can also run it manually: **Actions → "Sign Windows release
  (SignPath Foundation)" → Run workflow**, and enter a release tag.
- If a signing policy requires manual approval, approve the request in the
  SignPath console; the workflow waits (default 600s, adjustable via
  `wait-for-completion-timeout-in-seconds`).

> Note: SignPath Foundation certificates are **OV**, not EV. They establish a
> verified publisher and remove the "unknown publisher" wording; brand-new
> signing identities can still accumulate SmartScreen reputation for a while.

---

## Option B — Windows, with your own purchased certificate

If you buy an OV/EV certificate instead, the repo also supports signing inside
the Windows build job via `packaging/windows/sign.ps1`, which runs `signtool`
when these secrets exist:

| Secret | Meaning |
|--------|---------|
| `SYSWATCH_SIGN_PFX_BASE64` | base64 of the `.pfx` (only possible for older file-based certs) |
| `SYSWATCH_SIGN_PFX_PASSWORD` | the `.pfx` password |
| `SYSWATCH_SIGN_TIMESTAMP_URL` | optional timestamp URL (default DigiCert) |

Most certificates issued since mid-2023 are token/HSM-based and **cannot** be
exported as a `.pfx`; for those, use Option A (SignPath) or a cloud signing
service. Never commit a certificate or password to the repo.

---

## macOS (Apple notarization)

The macOS build job already signs and notarizes when Apple Developer secrets
are present (`APPLE_APP_CERT_P12_BASE64`, `APPLE_INSTALLER_CERT_P12_BASE64`,
`APPLE_CERT_PASSWORD`, `APPLE_APP_IDENTITY`, `APPLE_INSTALLER_IDENTITY`,
`APPLE_ID`, `APPLE_TEAM_ID`, `APPLE_APP_PASSWORD`). This needs a paid Apple
Developer account ($99/year) — there is no free Apple notarization.

---

## Verifying a signed build

- **Windows:** right-click the `.exe` → Properties → **Digital Signatures**, or
  `Get-AuthenticodeSignature .\SYSWATCH-Setup-x64.exe` in PowerShell.
- **macOS:** `codesign --verify --verbose` and `spctl --assess --type install`.
- Always compare the download against `SHA256SUMS.txt` on the release page.

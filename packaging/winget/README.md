# Publishing SYSWATCH to winget

Getting SYSWATCH into the **Windows Package Manager (winget)** lets people install it with:

```
winget install BurhanAbdullah.SYSWATCH
```

winget runs the installer through its own trusted process, so users don't get the
SmartScreen "unknown publisher" download prompt they'd see when double-clicking
the `.exe` from a browser. **winget does not require code signing** — it verifies
the installer by SHA-256 instead. This is the free alternative to a code-signing
certificate (it reduces the warning friction; a signed binary is still the only
thing that removes the publisher warning everywhere).

## Two ways to publish

### A. Automated, on every release (recommended)
The workflow `.github/workflows/winget-submit.yml` submits each GitHub release to
winget-pkgs automatically. It's dormant until you turn it on:

1. Create a **classic Personal Access Token** with the `public_repo` scope
   (GitHub → Settings → Developer settings → Tokens (classic)).
2. Add it as the repository **secret** `WINGET_TOKEN`.
3. Add the repository **variable** `WINGET_PUBLISH` = `true`.

On the next release the action forks `microsoft/winget-pkgs` and opens the PR for
you. The **first** submission of a new package goes through winget-pkgs
moderation (automated validation in a sandbox VM, sometimes a manual review).

### B. One-time manual first submission
If you'd rather submit the first version by hand, the ready manifests are in this
folder (`BurhanAbdullah.SYSWATCH.*.yaml`, schema 1.6.0). On a Windows machine:

```
winget install wingetcreate
wingetcreate submit --token <your_PAT> path\to\packaging\winget
```

or validate locally first:

```
winget validate packaging\winget
```

## Keeping the manifest in step
When the installer URL or hash changes, update `InstallerUrl` and
`InstallerSha256` in `BurhanAbdullah.SYSWATCH.installer.yaml` and bump
`PackageVersion` in all three files. The automated workflow handles this for you
on each release.

## Notes
- `ProductCode` is the Inno Setup uninstall key `{AppId}_is1`, which lets winget
  detect and upgrade existing installs.
- winget-pkgs may scrutinise a brand-new, unsigned security tool more closely;
  unsigned packages are allowed, but expect the first review to take a few days.

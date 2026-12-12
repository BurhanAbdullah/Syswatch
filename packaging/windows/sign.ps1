<#
  Authenticode-sign files when a code-signing certificate is configured; otherwise do nothing and say so.
  Never uses a self-made or test certificate for release artifacts.

  Required secrets (as environment variables):
    SYSWATCH_SIGN_PFX_BASE64   base64 of the PFX (Authenticode code-signing certificate)
    SYSWATCH_SIGN_PFX_PASSWORD PFX password
  Optional: SYSWATCH_SIGN_TIMESTAMP_URL (default http://timestamp.digicert.com)
  Exit codes: 0 signed and verified, 0 with "UNSIGNED" when not configured, non-zero on any signing failure.
#>
param([Parameter(Mandatory = $true)][string[]]$Files)
$ErrorActionPreference = 'Stop'
if (-not $env:SYSWATCH_SIGN_PFX_BASE64) {
  Write-Host "UNSIGNED: no Authenticode certificate configured (SYSWATCH_SIGN_PFX_BASE64). Signing gate remains open."
  exit 0
}
$signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" | Sort-Object FullName -Descending | Select-Object -First 1
if (-not $signtool) { throw 'signtool.exe not found' }
$pfx = Join-Path $env:RUNNER_TEMP 'syswatch-signing.pfx'
try {
  [IO.File]::WriteAllBytes($pfx, [Convert]::FromBase64String($env:SYSWATCH_SIGN_PFX_BASE64))
  $ts = if ($env:SYSWATCH_SIGN_TIMESTAMP_URL) { $env:SYSWATCH_SIGN_TIMESTAMP_URL } else { 'http://timestamp.digicert.com' }
  foreach ($file in $Files) {
    & $signtool.FullName sign /f $pfx /p $env:SYSWATCH_SIGN_PFX_PASSWORD /fd SHA256 /tr $ts /td SHA256 /d 'SYSWATCH' $file
    if ($LASTEXITCODE) { throw "signing failed: $file" }
    & $signtool.FullName verify /pa /v $file
    if ($LASTEXITCODE) { throw "signature verification failed: $file" }
  }
  Write-Host "SIGNED: $($Files -join ', ')"
} finally {
  Remove-Item -Force $pfx -ErrorAction SilentlyContinue
}

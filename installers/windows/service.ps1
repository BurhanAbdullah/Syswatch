<#
  SYSWATCH Windows service lifecycle (called by the installer/uninstaller; also usable by administrators).

  Install   : create/update the SCM service (NT AUTHORITY\LocalService, per-service SID, minimal privileges),
              restrict %ProgramData%\SYSWATCH with ACLs, register the event-log source, start, verify health.
  Uninstall : stop and delete the service. Local state and keys in %ProgramData%\SYSWATCH are PRESERVED.
  Purge     : Uninstall, then delete %ProgramData%\SYSWATCH (irreversible; back up evidence and keys first).
#>
param(
  [Parameter(Mandatory = $true)][ValidateSet('Install', 'Uninstall', 'Purge')][string]$Action,
  [string]$AppDir = ''
)
$ErrorActionPreference = 'Stop'
# Windows PowerShell 5.1 leaves $PSScriptRoot empty inside param() defaults; resolve it here.
if (-not $AppDir) { $AppDir = Split-Path -Parent $PSScriptRoot }
$Name = 'SYSWATCH'
$Data = Join-Path $env:ProgramData 'SYSWATCH'
$LogDir = Join-Path $Data 'logs'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
Start-Transcript -Path (Join-Path $LogDir 'install.log') -Append | Out-Null

function Invoke-Checked([string]$File, [string[]]$Arguments) {
  & $File @Arguments | Out-Host
  if ($LASTEXITCODE -ne 0) { throw "$File $($Arguments -join ' ') failed with exit code $LASTEXITCODE" }
}

function Remove-SyswatchService {
  $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
  if ($null -ne $svc) {
    if ($svc.Status -ne 'Stopped') { Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue; $svc.WaitForStatus('Stopped', '00:00:30') }
    Invoke-Checked "$env:SystemRoot\System32\sc.exe" @('delete', $Name)
  }
}

try {
  switch ($Action) {
    'Install' {
      $exe = Join-Path $AppDir 'syswatch.exe'
      if (!(Test-Path $exe)) { throw "missing $exe" }
      $bin = "`"$exe`" service"
      $sc = "$env:SystemRoot\System32\sc.exe"
      # New-Service / Win32_Service.Change take structured arguments. sc.exe is avoided here
      # because Windows PowerShell 5.1 mangles the embedded quotes in "binPath=" (sc error 1639).
      if (-not (Get-Service -Name $Name -ErrorAction SilentlyContinue)) {
        New-Service -Name $Name -BinaryPathName $bin -DisplayName 'SYSWATCH Host Security Monitor' -StartupType Automatic | Out-Null
      }
      $svcObj = Get-CimInstance Win32_Service -Filter "Name='$Name'"
      $change = Invoke-CimMethod -InputObject $svcObj -MethodName Change -Arguments @{
        PathName = $bin; StartName = 'NT AUTHORITY\LocalService'; StartPassword = ''; StartMode = 'Automatic' }
      if ($change.ReturnValue -ne 0) { throw "Win32_Service.Change failed with code $($change.ReturnValue)" }
      Invoke-Checked $sc @('description', $Name, 'SYSWATCH local-first host security monitor (loopback dashboard on 127.0.0.1:8080).')
      Invoke-Checked $sc @('failure', $Name, 'reset=', '86400', 'actions=', 'restart/5000/restart/10000/restart/30000')
      Invoke-Checked $sc @('sidtype', $Name, 'unrestricted')
      Invoke-Checked $sc @('privs', $Name, 'SeChangeNotifyPrivilege')

      foreach ($sub in @('state', 'logs', 'keys')) { New-Item -ItemType Directory -Force -Path (Join-Path $Data $sub) | Out-Null }
      # SYSTEM + Administrators: full. The service SID (NT SERVICE\SYSWATCH) only: read data root and keys,
      # modify state and logs. No access for other users, including other LocalService services.
      Invoke-Checked icacls.exe @($Data, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F',
                                  'NT SERVICE\SYSWATCH:(OI)(CI)RX')
      foreach ($sub in @('state', 'logs')) {
        Invoke-Checked icacls.exe @((Join-Path $Data $sub), '/grant', 'NT SERVICE\SYSWATCH:(OI)(CI)M')
      }

      $envKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
      $managed = @("SYSWATCH_STATE_DIR=$(Join-Path $Data 'state')", "SYSWATCH_KEY_DIR=$(Join-Path $Data 'keys')",
                   'SYSWATCH_KEY_BACKEND=dpapi', 'SYSWATCH_DPAPI_SCOPE=machine')
      # Upgrade: keep operator settings (e.g. SYSWATCH_STATE_ENCRYPTION) that the installer does not manage.
      $existing = @((Get-ItemProperty -Path $envKey -Name 'Environment' -ErrorAction SilentlyContinue).Environment)
      $managedNames = $managed | ForEach-Object { ($_ -split '=', 2)[0] }
      $kept = @($existing | Where-Object { $_ -and ($managedNames -notcontains ($_ -split '=', 2)[0]) })
      New-ItemProperty -Path $envKey -Name 'Environment' -PropertyType MultiString -Force -Value (@($managed) + $kept) | Out-Null

      if (-not [System.Diagnostics.EventLog]::SourceExists('SYSWATCH')) { New-EventLog -LogName Application -Source 'SYSWATCH' }

      Start-Service -Name $Name
      $healthy = $false
      for ($i = 0; $i -lt 60 -and -not $healthy; $i++) {
        Start-Sleep -Seconds 1
        try {
          $h = Invoke-RestMethod -Uri 'http://127.0.0.1:8080/api/health' -TimeoutSec 2
          $healthy = ($h.ok -eq $true -and $h.service -eq 'syswatch')
        } catch {}
      }
      if (-not $healthy) {
        & $sc queryex $Name | Out-Host
        $svcLog = Join-Path $LogDir 'service.log'
        if (Test-Path $svcLog) { Get-Content $svcLog -Tail 40 | Out-Host }
        Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; StartTime = (Get-Date).AddMinutes(-5) } -ErrorAction SilentlyContinue |
          Select-Object -First 10 | Format-List TimeCreated, Message | Out-Host
        throw 'SYSWATCH service did not become healthy within 60 seconds'
      }
      Write-Host 'SYSWATCH service installed and healthy.'
    }
    'Uninstall' {
      Remove-SyswatchService
      Write-Host "SYSWATCH service removed; local state preserved at $Data"
    }
    'Purge' {
      Remove-SyswatchService
      Stop-Transcript | Out-Null
      Remove-Item -Recurse -Force -Path $Data
      Write-Host "SYSWATCH service removed and $Data deleted."
      exit 0
    }
  }
  exit 0
} catch {
  Write-Error $_
  exit 1
} finally {
  try { Stop-Transcript | Out-Null } catch {}
}

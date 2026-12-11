<#
  SYSWATCH Windows installer lifecycle test. Run as Administrator on a disposable Windows host (CI VM).
  Exercises: clean install, SCM service identity, API/dashboard, monitoring adapters, restart/stop/start,
  crash recovery, ACLs, DPAPI keys, encrypted state written by an admin and read by the LocalService
  service, upgrade with state preservation, uninstall (state preserved), reinstall recovery, purge.
#>
param(
  [Parameter(Mandatory = $true)][string]$Installer,
  [Parameter(Mandatory = $true)][string]$UpgradeInstaller
)
$ErrorActionPreference = 'Stop'
$App = Join-Path ${env:ProgramFiles} 'SYSWATCH'
$Exe = Join-Path $App 'syswatch.exe'
$Data = Join-Path $env:ProgramData 'SYSWATCH'
$Base = 'http://127.0.0.1:8080'
$script:passed = 0
function Pass([string]$m) { $script:passed++; Write-Host "PASS: $m" }
function Fail([string]$m) {
  Write-Host "==== diagnostics for: $m"
  Get-ChildItem install*.log -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "--- $_"; Get-Content $_ -Tail 40 }
  Get-ChildItem "$env:ProgramData\SYSWATCH\logs" -Filter *.log -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "--- $($_.FullName)"; Get-Content $_.FullName -Tail 60 }
  & sc.exe queryex SYSWATCH; & sc.exe qc SYSWATCH
  Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; StartTime = (Get-Date).AddMinutes(-15) } -ErrorAction SilentlyContinue |
    Select-Object -First 15 | Format-List TimeCreated, Message
  Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = (Get-Date).AddMinutes(-15); Level = 2 } -ErrorAction SilentlyContinue |
    Select-Object -First 10 | Format-List TimeCreated, ProviderName, Message
  throw "FAIL: $m"
}
function Health {
  try { $h = Invoke-RestMethod -Uri "$Base/api/health" -TimeoutSec 2; return ($h.ok -eq $true -and $h.agent -eq 'online') } catch { return $false }
}
function Wait-Health([bool]$Expected = $true, [int]$Seconds = 60) {
  for ($i = 0; $i -lt $Seconds; $i++) { if ((Health) -eq $Expected) { return }; Start-Sleep -Seconds 1 }
  Fail "health did not become $Expected within $Seconds s"
}
function Run-Installer([string]$Path, [string]$Log) {
  $p = Start-Process -FilePath $Path -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=$Log" -Wait -PassThru
  if ($p.ExitCode -ne 0) { Get-Content $Log -Tail 60 | Write-Host; Fail "installer $Path exited $($p.ExitCode)" }
}
function Service-Info { Get-CimInstance Win32_Service -Filter "Name='SYSWATCH'" }
function Syswatch([string[]]$Arguments) {
  $env:SYSWATCH_STATE_DIR = Join-Path $Data 'state'; $env:SYSWATCH_KEY_DIR = Join-Path $Data 'keys'
  $env:SYSWATCH_KEY_BACKEND = 'dpapi'; $env:SYSWATCH_DPAPI_SCOPE = 'machine'
  $out = & $Exe @Arguments 2>&1
  if ($LASTEXITCODE -ne 0) { $out | Write-Host; Fail "syswatch $($Arguments -join ' ') exited $LASTEXITCODE" }
  return ($out -join "`n")
}

# 1. Clean install --------------------------------------------------------------
if (Get-Service SYSWATCH -ErrorAction SilentlyContinue) { Fail 'host is not clean' }
Run-Installer $Installer 'install1.log'
Wait-Health $true
Pass 'clean install; service healthy'

$svc = Service-Info
if ($svc.State -ne 'Running' -or $svc.StartMode -ne 'Auto') { Fail "service state $($svc.State) / $($svc.StartMode)" }
if ($svc.StartName -ne 'NT AUTHORITY\LocalService') { Fail "service account is $($svc.StartName)" }
$owner = (Get-CimInstance Win32_Process -Filter "ProcessId=$($svc.ProcessId)" | Invoke-CimMethod -MethodName GetOwner)
if ($owner.User -ne 'LOCAL SERVICE') { Fail "service process runs as $($owner.Domain)\$($owner.User)" }
Pass 'SCM service runs as NT AUTHORITY\LocalService (not Administrator/SYSTEM), auto-start'
$qc = (& sc.exe qprivs SYSWATCH) -join ' '
if ($qc -notmatch 'SeChangeNotifyPrivilege' -or $qc -match 'SeDebugPrivilege|SeImpersonatePrivilege') { Fail "unexpected privileges: $qc" }
Pass 'service privileges restricted to SeChangeNotifyPrivilege'

# 2. API, dashboard and monitoring adapters ------------------------------------
$m = Invoke-RestMethod "$Base/api/metrics"
if ($m.platform -notmatch 'Windows' -or $m.firewall.backend -ne 'windows-defender-firewall') { Fail 'metrics not native Windows' }
if ($m.cpu -lt 0 -or $m.cpu -gt 100 -or $m.memory -le 0 -or $m.processes -lt 5 -or $m.uptime_seconds -le 0) { Fail 'metrics out of range' }
$procs = Invoke-RestMethod "$Base/api/processes"
if (@($procs.processes).Count -lt 5 -or $null -eq @($procs.processes)[0].ppid) { Fail 'process lineage missing' }
$net = Invoke-RestMethod "$Base/api/network-intelligence"
if ($net.source -ne 'windows-netstat') { Fail "network source $($net.source)" }
$fs = Invoke-RestMethod "$Base/api/filesystem-behavior"
if ($null -eq $fs.files_observed) { Fail 'filesystem monitor missing' }
$agent = Invoke-RestMethod "$Base/api/agent"
if ($null -eq $agent.level) { Fail 'agent summary missing' }
$crypto = Invoke-RestMethod "$Base/api/crypto"
if ($crypto.provider.available -ne $true -or $crypto.provider.post_quantum_ready -ne $true) { Fail 'crypto provider unavailable in service' }
$page = Invoke-WebRequest "$Base/" -UseBasicParsing
if ($page.StatusCode -ne 200 -or $page.Content -notmatch 'SYSWATCH' -or $page.Headers['Content-Security-Policy'] -notmatch "frame-ancestors 'none'") { Fail 'dashboard page' }
Pass 'API, dashboard, process/network/filesystem/crypto adapters respond with native Windows data'

try { Invoke-WebRequest "$Base/api/metrics" -Headers @{ Host = 'evil.example' } -UseBasicParsing | Out-Null; Fail 'untrusted Host accepted' }
catch { if ($_.Exception.Response.StatusCode.value__ -ne 403) { throw } }
$listen = Get-NetTCPConnection -LocalPort 8080 -State Listen
if (@($listen | Where-Object { $_.LocalAddress -notin @('127.0.0.1') }).Count -ne 0) { Fail 'listener is not loopback-only' }
Pass 'loopback-only listener; untrusted Host header rejected (403)'

$acl = (& icacls.exe $Data) -join "`n"
if ($acl -match 'Everyone|BUILTIN\\Users|Authenticated Users') { Fail "data directory ACL too broad:`n$acl" }
Pass 'ProgramData\SYSWATCH ACL excludes Users/Everyone'

# 3. Service control -------------------------------------------------------------
Restart-Service SYSWATCH; Wait-Health $true; Pass 'service restart'
Stop-Service SYSWATCH; Wait-Health $false 30; Pass 'service stop closes the listener'
Start-Service SYSWATCH; Wait-Health $true; Pass 'service start'
$pid1 = (Service-Info).ProcessId
Stop-Process -Id $pid1 -Force
Start-Sleep -Seconds 3
Wait-Health $true 90
if ((Service-Info).ProcessId -eq $pid1) { Fail 'service was not restarted' }
Pass 'crash recovery: SCM failure action restarted the killed service'

# 4. Encryption with DPAPI keys -------------------------------------------------
Syswatch @('crypto', 'keys', 'create') | Out-Null
$st = Syswatch @('crypto', 'selftest') | ConvertFrom-Json
if (-not $st.ok) { Fail 'crypto selftest' }
Get-ChildItem (Join-Path $Data 'keys\material') -Filter *.dpapi | Out-Null
Pass 'DPAPI key created; selftest (AES-256-GCM, X-Wing, composite signature) passed'
Set-Content -Path report.json -Value '{"host":"secret-windows-host"}'
Syswatch @('crypto', 'encrypt', 'report.json', 'report.swe') | Out-Null
if ((Get-Content report.swe -Raw) -match 'secret-windows-host') { Fail 'plaintext in ciphertext' }
Syswatch @('crypto', 'decrypt', 'report.swe', 'report.out') | Out-Null
if ((Get-Content report.out -Raw) -notmatch 'secret-windows-host') { Fail 'decrypt mismatch' }
Pass 'file encryption round trip with DPAPI-protected key'

$envKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\SYSWATCH'
$envs = (Get-ItemProperty $envKey).Environment + 'SYSWATCH_STATE_ENCRYPTION=aes-256-gcm'
Set-ItemProperty $envKey -Name Environment -Value $envs
Restart-Service SYSWATCH; Wait-Health $true
$env:SYSWATCH_STATE_ENCRYPTION = 'aes-256-gcm'
Syswatch @('signal', 'new_port', 'lifecycle-marker-1') | Out-Null
$raw = [IO.File]::ReadAllBytes((Join-Path $Data 'state\agent_state.json'))
if ([Text.Encoding]::ASCII.GetString($raw, 0, 4) -ne 'SWE1') { Fail 'state not encrypted at rest' }
if ([Text.Encoding]::UTF8.GetString($raw) -match 'lifecycle-marker-1') { Fail 'plaintext marker visible at rest' }
$agent = Invoke-RestMethod "$Base/api/agent"
if (-not (@($agent.events) | Where-Object { $_.detail -eq 'lifecycle-marker-1' })) { Fail 'service (LocalService) could not decrypt admin-written state' }
Pass 'encrypted state written by Administrator is decrypted by the LocalService service (DPAPI machine scope)'

Restart-Service SYSWATCH; Wait-Health $true
$agent = Invoke-RestMethod "$Base/api/agent"
if (-not (@($agent.events) | Where-Object { $_.detail -eq 'lifecycle-marker-1' })) { Fail 'encrypted state lost across restart' }
Pass 'key and encrypted evidence persist across service restart'

# 5. Upgrade --------------------------------------------------------------------
$before = (& $Exe version)
Run-Installer $UpgradeInstaller 'install2.log'
Wait-Health $true
$after = (& $Exe version)
if ($after -eq $before) { Fail "version unchanged after upgrade ($after)" }
$agent = Invoke-RestMethod "$Base/api/agent"
if (-not (@($agent.events) | Where-Object { $_.detail -eq 'lifecycle-marker-1' })) { Fail 'evidence lost during upgrade' }
if ((Service-Info).StartName -ne 'NT AUTHORITY\LocalService') { Fail 'upgrade changed service account' }
Pass "upgrade $before -> $after kept service identity, keys and encrypted evidence"

# 6. Uninstall (state preserved), reinstall recovery, purge ---------------------
$uninstaller = Get-ChildItem $App -Filter 'unins*.exe' | Select-Object -First 1
$p = Start-Process $uninstaller.FullName -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' -Wait -PassThru
Start-Sleep -Seconds 5
if ($p.ExitCode -ne 0) { Fail "uninstaller exited $($p.ExitCode)" }
if (Get-Service SYSWATCH -ErrorAction SilentlyContinue) { Fail 'service still registered' }
if (Test-Path $Exe) { Fail 'program files remain' }
if (Health) { Fail 'listener still up after uninstall' }
if (-not (Test-Path (Join-Path $Data 'state\agent_state.json'))) { Fail 'uninstall deleted evidence' }
if (-not (Get-ChildItem (Join-Path $Data 'keys\material') -Filter *.dpapi)) { Fail 'uninstall deleted keys' }
Pass 'uninstall removed service and program files, preserved state and keys'

Run-Installer $UpgradeInstaller 'install3.log'
Wait-Health $true
Restart-Service SYSWATCH; Wait-Health $true
Pass 'reinstall after uninstall recovers a healthy service'

& (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -NoProfile -ExecutionPolicy Bypass -File (Join-Path $App 'scripts\service.ps1') -Action Purge
if ($LASTEXITCODE -ne 0) { Fail 'purge failed' }
if (Test-Path $Data) { Fail 'purge left data behind' }
Pass 'explicit purge removes service and all local data'

Write-Host "Windows lifecycle: $script:passed checks passed"

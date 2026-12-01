<#
.SYNOPSIS
  Founder-run check of the UDCS Agent MSI on this PC: install (over an existing script or
  MSI install), uninstall (keeping the node identity), reinstall. Run elevated:

    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\acceptance\msi_install_check.ps1 -Msi .\dist\udcs-agent-0.1.0-x64.msi

  No enrollment properties are passed: an enrolled PC stays enrolled, an unenrolled one
  stays local-only. The PC ends with the MSI version installed and running.
  Evidence: docs/acceptance/data/machines/<label>/msi-install-check[-n].json (no host names).
  msiexec logs go to %TEMP%\udcs-msi-*.log (they contain the machine name; not committed).
#>
param([Parameter(Mandatory)][string]$Msi)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an elevated PowerShell (Run as administrator).'
}
$Msi = (Resolve-Path $Msi).Path
. (Join-Path $PSScriptRoot 'evidence_paths.ps1')

$ServiceName = 'UDCSAgent'
$InstallDir = "$env:ProgramFiles\UDCS\Agent"
$DataDir = "$env:ProgramData\UDCS\agent"
$RunKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
$UpgradeCode = '{5B8BB01A-7170-4321-AE56-7C71185048A1}'

function Get-Product {
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $codes = @($installer.RelatedProducts($UpgradeCode))
    if ($codes.Count -eq 0) { return $null }
    $code = $codes[0]
    return [ordered]@{ registered = $true; version = [string]$installer.ProductInfo($code, 'VersionString') }
}
function Get-State {
    $svc = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
    $helper = (Get-ItemProperty -Path $RunKey -Name 'UDCSSessionHelper' -ErrorAction SilentlyContinue)
    [ordered]@{
        service_present = [bool]$svc
        service_state = $(if ($svc) { [string]$svc.State } else { $null })
        service_account = $(if ($svc) { [string]$svc.StartName } else { $null })
        service_start_mode = $(if ($svc) { [string]$svc.StartMode } else { $null })
        service_runs_from_install_dir = $(if ($svc) { $svc.PathName -like "*$InstallDir*" } else { $false })
        helper_registered = [bool]$helper
        install_dir_present = Test-Path (Join-Path $InstallDir 'run_service.py')
        installer_scripts_present = Test-Path (Join-Path $InstallDir 'installer\install-agent.ps1')
        data_dir_present = Test-Path $DataDir
        enrolled = Test-Path (Join-Path $DataDir 'node-credential.bin')
        product = Get-Product
    }
}
function Invoke-Msiexec([string]$verb, [string]$tag) {
    $log = Join-Path $env:TEMP "udcs-msi-$tag.log"
    $p = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList @($verb, "`"$Msi`"", '/qn', '/norestart', '/l*v', "`"$log`"") -Wait -PassThru
    return [ordered]@{ exit_code = $p.ExitCode; seconds = $null }
}
function Wait-Running([int]$seconds = 60) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        $s = Get-Service $ServiceName -ErrorAction SilentlyContinue
        if ($s -and $s.Status -eq 'Running') { return $true }
        Start-Sleep -Seconds 2
    }
    return $false
}
function Timed([scriptblock]$body) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = & $body
    $r.seconds = [Math]::Round($sw.Elapsed.TotalSeconds, 1)
    return $r
}

$evidence = [ordered]@{
    schema = 1
    kind = 'msi-install-check'
    generated_utc = (Get-Date).ToUniversalTime().ToString('o')
    machine = Get-MachineFacts
    msi = [ordered]@{ name = Split-Path $Msi -Leaf; sha256 = (Get-FileHash -Algorithm SHA256 $Msi).Hash.ToLower(); bytes = (Get-Item $Msi).Length }
    steps = [ordered]@{}
    checks = [ordered]@{}
}

$evidence.steps.before = Get-State
$wasEnrolled = $evidence.steps.before.enrolled

$install = Timed { Invoke-Msiexec '/i' 'install' }
$install.running = Wait-Running
$install.state = Get-State
$evidence.steps.install = $install

$uninstall = Timed { Invoke-Msiexec '/x' 'uninstall' }
$uninstall.state = Get-State
$evidence.steps.uninstall = $uninstall

$reinstall = Timed { Invoke-Msiexec '/i' 'reinstall' }
$reinstall.running = Wait-Running
$reinstall.state = Get-State
$evidence.steps.reinstall = $reinstall

$i = $install.state; $u = $uninstall.state; $r = $reinstall.state
$c = $evidence.checks
$c.install_exit_ok = $install.exit_code -in 0, 3010
$c.install_service_running = $install.running -and $i.service_account -eq 'LocalSystem' -and $i.service_runs_from_install_dir
$c.install_registered_with_windows = [bool]$i.product
$c.install_helper_and_scripts = $i.helper_registered -and $i.installer_scripts_present
$c.install_kept_identity = ($i.enrolled -eq $wasEnrolled)
$c.uninstall_exit_ok = $uninstall.exit_code -in 0, 3010
$c.uninstall_removed_service_helper_files = (-not $u.service_present) -and (-not $u.helper_registered) -and (-not $u.install_dir_present) -and (-not $u.product)
$c.uninstall_kept_data = $u.data_dir_present -and ($u.enrolled -eq $wasEnrolled)
$c.reinstall_exit_ok = $reinstall.exit_code -in 0, 3010
$c.reinstall_service_running = $reinstall.running -and $r.service_account -eq 'LocalSystem' -and $r.service_runs_from_install_dir -and $r.helper_registered
$c.reinstall_kept_identity = ($r.enrolled -eq $wasEnrolled)
$evidence.verdict = $(if (@($c.Values | Where-Object { -not $_ }).Count -eq 0) { 'PASS' } else { 'FAIL' })

$repo = Split-Path (Split-Path $PSScriptRoot)
$dir = Split-Path (Get-MachineEvidencePath (Join-Path $repo 'docs\acceptance\data'))
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$n = 1
do { $suffix = $(if ($n -eq 1) { '' } else { "-$n" }); $out = Join-Path $dir "msi-install-check$suffix.json"; $n++ } while (Test-Path -LiteralPath $out)
$evidence | ConvertTo-Json -Depth 8 | Set-Content -Path $out -Encoding UTF8
foreach ($k in $c.Keys) { '{0} {1}' -f $(if ($c[$k]) { '[ OK ]' } else { '[FAIL]' }), $k }
"verdict: $($evidence.verdict)"
"evidence: $out"
"msiexec logs: $env:TEMP\udcs-msi-*.log"

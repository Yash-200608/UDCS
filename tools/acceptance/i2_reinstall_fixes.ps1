<#
.SYNOPSIS
  I-2: upgrade the installed UDCSAgent to the build with fixes 1-3, then measure it.
  Elevated. Keeps the node local-only (no enrollment). -Rollback restores the old build.

.DESCRIPTION
  What it does, in order. Nothing is changed before every precondition holds.
    1. Preconditions: UDCSAgent is running the expected old build (app.py hash of
       c5dd16f + the cd02387 gpu_probe.py); no backup folder exists yet; the staged build's
       udcs_agent + udcs_shared code matches the expected digest (agent code of 8a531d7,
       packaged at ec44633: 62 files).
    2. Backs up Program Files\UDCS\Agent to Program Files\UDCS\Agent.backup-c5dd16f
       (admin-only, like the install itself).
    3. Stops the per-session helper(s) running from the install folder: they hold
       pythonw.exe and the Python DLLs open, which robocopy cannot replace. Without a helper
       report the governor assumes ACTIVE and lends less (fail-safe). The helper comes back
       at the next sign-in, or start it from a NORMAL (not elevated) PowerShell:
         & "C:\Program Files\UDCS\Agent\python\pythonw.exe" -I "C:\Program Files\UDCS\Agent\run_helper.py"
    4. Stops the service and checks that no process still runs from the install folder
       (if one does: restarts the service and stops, with nothing else changed).
    5. Runs infrastructure\windows\install-agent.ps1 -Staging <stage> (its upgrade path;
       no -ControllerUrl, so the node stays local-only). If it fails, it reinstalls the
       backup automatically and reports that.
    6. Verifies the installed code digest, that the service runs as LocalSystem in
       session 0, and moves the old build's E1 result aside (it would otherwise be read as
       the new build's E1 state).
    7. After -SettleSeconds, measures with service_overhead_check.ps1 (idle). Then, unless
       -SkipE1, requests E1 from the service, waits for it, and measures again.
    8. Writes docs\acceptance\data\machines\<label>\i2-reinstall-fixes.json (next free
       name; never overwrites). The overhead checks write their own service-overhead-<n>.json.
  Data in ProgramData\UDCS\agent is kept (the installer re-applies its ACL). No reboot.

  Exit codes: 0 done and every check passed; 1 done but a check failed; 2 stopped before
  any change; 3 the upgrade failed and the backup was reinstalled (see the message).

.EXAMPLE
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\acceptance\i2_reinstall_fixes.ps1
.EXAMPLE
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\acceptance\i2_reinstall_fixes.ps1 -Rollback
#>
[CmdletBinding()]
param(
    [string]$Staging = "$env:TEMP\udcs-agent-stage-ec44633",
    [ValidateRange(60, 3600)][int]$MeasureSeconds = 300,
    [ValidateRange(0, 900)][int]$SettleSeconds = 120,
    [ValidateRange(60, 900)][int]$E1TimeoutSeconds = 300,
    [switch]$SkipE1,
    [switch]$Rollback
)
$ErrorActionPreference = 'Stop'
$Repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
. (Join-Path $PSScriptRoot 'evidence_paths.ps1')
. (Join-Path $PSScriptRoot 'overhead.ps1')
$Service = 'UDCSAgent'
$Install = "$env:ProgramFiles\UDCS\Agent"
$Data = "$env:ProgramData\UDCS\agent"
$Backup = "$env:ProgramFiles\UDCS\Agent.backup-c5dd16f"
$Installer = Join-Path $Repo 'infrastructure\windows\install-agent.ps1'
$OverheadCheck = Join-Path $PSScriptRoot 'service_overhead_check.ps1'
$OldAppSha = 'fef59f3f77c6bb1d36b9750adeb3dccfffea5b330790e0919ebbdbe00d87eace'  # installed: c5dd16f + cd02387 probe
$NewDigest = '582f378fd1e2250639e1424848edfc8068e11a0406529747b45688981670acb5'  # 8a531d7 agent code, 62 files
$NewBuild = 'ec44633 (agent code 8a531d7: I-2 fixes 1-3)'

function Stop-Unchanged([string]$Why) {
    Write-Host "Stopped, nothing changed: $Why" -ForegroundColor Yellow
    exit 2
}

function Get-CodeDigest([string]$Root) {
    # SHA-256 over "relpath<TAB>sha256\n" (sorted, ordinal) for every file of the two agent
    # packages under <Root>\site, CRLF normalised to LF at the byte level, __pycache__ and
    # .pyc excluded. Matches the digest computed from git for the committed tree.
    $site = Join-Path $Root 'site'
    $latin1 = [Text.Encoding]::GetEncoding(28591)  # byte-preserving round trip
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $lines = foreach ($pkg in 'udcs_agent', 'udcs_shared') {
            $base = Join-Path $site $pkg
            if (-not (Test-Path -LiteralPath $base)) { continue }
            Get-ChildItem -LiteralPath $base -Recurse -File | Where-Object {
                $_.FullName -notmatch '\\__pycache__\\' -and $_.Extension -ne '.pyc'
            } | ForEach-Object {
                $bytes = $latin1.GetBytes($latin1.GetString([IO.File]::ReadAllBytes($_.FullName)).Replace("`r`n", "`n"))
                $rel = $_.FullName.Substring($site.Length + 1).Replace('\', '/')
                "$rel`t" + (-join ($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') }))
            }
        }
        $sorted = [string[]]@($lines)
        [Array]::Sort($sorted, [StringComparer]::Ordinal)
        $text = ($sorted | ForEach-Object { "$_`n" }) -join ''
        [ordered]@{
            files = $sorted.Count
            digest = -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text)) | ForEach-Object { $_.ToString('x2') })
        }
    } finally { $sha.Dispose() }
}

function Get-ServiceState {
    $s = Get-CimInstance Win32_Service -Filter "Name='$Service'" -ErrorAction SilentlyContinue
    if (-not $s) { return [ordered]@{ present = $false } }
    $session = $null
    if ($s.ProcessId) { $session = (Get-Process -Id $s.ProcessId -ErrorAction SilentlyContinue).SessionId }
    [ordered]@{ present = $true; state = $s.State; pid = $s.ProcessId; account = $s.StartName; session = $session; start_mode = $s.StartMode }
}

function Get-InstallProcesses {
    # Every process whose executable is under the install folder (service, helper, workloads).
    @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($Install + '\', [StringComparison]::OrdinalIgnoreCase) })
}

function Stop-Helpers {
    $helpers = @(Get-InstallProcesses | Where-Object { $_.CommandLine -like '*run_helper.py*' })
    foreach ($h in $helpers) { Stop-Process -Id $h.ProcessId -Force -ErrorAction SilentlyContinue }
    $helpers.Count
}

function Invoke-Installer([string]$From) {
    & $Installer -Staging $From | Out-Host
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run from an elevated PowerShell. This script never elevates itself.'
}
if (-not (Test-Path -LiteralPath $Installer)) { Stop-Unchanged "missing $Installer." }

# -- rollback mode -----------------------------------------------------------------------------
if ($Rollback) {
    if (-not (Test-Path -LiteralPath (Join-Path $Backup 'run_service.py'))) { Stop-Unchanged "no backup at $Backup." }
    if ((Get-ContentSha256 (Join-Path $Backup 'site\udcs_agent\app.py')) -ne $OldAppSha) { Stop-Unchanged "the backup at $Backup is not the expected old build." }
    $stopped = Stop-Helpers
    Write-Host "Rolling back to the backup (stopped $stopped helper process(es))..."
    Invoke-Installer $Backup
    $now = Get-ContentSha256 (Join-Path $Install 'site\udcs_agent\app.py')
    $state = Get-ServiceState
    Write-Host ("installed app.py is the old build: {0}; service {1} (pid {2})" -f ($now -eq $OldAppSha), $state.state, $state.pid)
    Write-Host "The backup is kept at $Backup; remove it by hand (rd /s /q) once you no longer need it."
    if ($now -ne $OldAppSha -or $state.state -ne 'Running') { exit 1 }
    exit 0
}

# -- 1. preconditions --------------------------------------------------------------------------
$before = Get-ServiceState
if (-not $before.present -or $before.state -ne 'Running') { Stop-Unchanged 'UDCSAgent is not installed and running.' }
$installedApp = Get-ContentSha256 (Join-Path $Install 'site\udcs_agent\app.py')
if ($installedApp -ne $OldAppSha) {
    $already = (Get-CodeDigest $Install).digest -eq $NewDigest
    if ($already) { Stop-Unchanged 'the installed build already is the fixes 1-3 build.' }
    Stop-Unchanged "the installed build is not the expected old one (app.py sha256 $installedApp)."
}
if (Test-Path -LiteralPath $Backup) { Stop-Unchanged "$Backup already exists. Inspect it; remove it or use -Rollback." }
if (-not (Test-Path -LiteralPath (Join-Path $Staging 'run_service.py'))) { Stop-Unchanged "no staged build at $Staging." }
$stageCode = Get-CodeDigest $Staging
if ($stageCode.digest -ne $NewDigest) { Stop-Unchanged "the staged build's code is not the expected one ($($stageCode.files) files, digest $($stageCode.digest))." }
$workloads = $null
$registry = Join-Path $Data 'workloads\registry.json'
if (Test-Path -LiteralPath $registry) {
    try { $workloads = @((Get-Content -LiteralPath $registry -Raw | ConvertFrom-Json).workloads | ForEach-Object { [ordered]@{ id = $_.id; state = $_.state } }) } catch { $workloads = 'unreadable' }
}
Write-Host ("Upgrading UDCSAgent (pid {0}) from c5dd16f to {1}." -f $before.pid, $NewBuild)

# -- 2. backup -----------------------------------------------------------------------------------
robocopy $Install $Backup /MIR /R:2 /W:1 /NFL /NDL /NJH /NJS /NP | Out-Null
if ($LASTEXITCODE -ge 8) { throw "backup failed (robocopy $LASTEXITCODE); the installed service was not touched. Remove $Backup before retrying." }
if ((Get-ContentSha256 (Join-Path $Backup 'site\udcs_agent\app.py')) -ne $OldAppSha) { throw "the backup does not verify; the installed service was not touched. Remove $Backup before retrying." }
Write-Host "Backup: $Backup"

# -- 3. + 4. helper and service stopped, nothing left running from the install folder -----------
$helpersStopped = Stop-Helpers
Stop-Service -Name $Service -Force
(Get-Service $Service).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
Start-Sleep -Seconds 2
$left = @(Get-InstallProcesses)
if ($left.Count) {
    Start-Service -Name $Service
    Write-Host ("Stopped: {0} process(es) still run from {1} ({2}). The service was restarted on the old build; nothing else changed." -f $left.Count, $Install, (($left | ForEach-Object { $_.Name }) -join ', ')) -ForegroundColor Yellow
    exit 2
}

# -- 5. upgrade (automatic rollback on failure) ---------------------------------------------------
try {
    Invoke-Installer $Staging
} catch {
    Write-Host "The upgrade failed: $($_.Exception.Message). Reinstalling the backup..." -ForegroundColor Red
    Stop-Helpers | Out-Null
    try { Invoke-Installer $Backup } catch { Write-Host "Rollback also failed: $($_.Exception.Message). Run this script with -Rollback." -ForegroundColor Red }
    exit 3
}

# -- 6. verify, and move the old build's E1 result aside -----------------------------------------
$installedCode = Get-CodeDigest $Install
$after = Get-ServiceState
$installOk = ($installedCode.digest -eq $NewDigest) -and ($after.state -eq 'Running') -and ($after.account -eq 'LocalSystem') -and ($after.session -eq 0) -and ($after.pid -ne $before.pid)
$oldE1 = Join-Path $Data 'diagnostics\gpu-result.json'
$movedE1 = $null
if (Test-Path -LiteralPath $oldE1) {
    $movedE1 = "gpu-result.json.c5dd16f-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
    Rename-Item -LiteralPath $oldE1 -NewName $movedE1
}
Write-Host ("Installed: code digest ok={0}; service {1}, pid {2}, {3}, session {4}" -f ($installedCode.digest -eq $NewDigest), $after.state, $after.pid, $after.account, $after.session)
if (-not $installOk) { Write-Host 'The install does not verify; measuring anyway so the state is recorded. -Rollback restores the old build.' -ForegroundColor Red }

# -- 7. measure: idle, then after E1 ----------------------------------------------------------------
function Invoke-OverheadCheck([string]$Note) {
    $evidenceDir = Split-Path (Get-MachineEvidencePath (Join-Path $Repo 'docs\acceptance\data'))
    $known = @(Get-ChildItem -LiteralPath $evidenceDir -Filter 'service-overhead*.json' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    & $OverheadCheck -Seconds $MeasureSeconds -Note $Note | Out-Host
    $code = $LASTEXITCODE
    $new = @(Get-ChildItem -LiteralPath $evidenceDir -Filter 'service-overhead*.json' | Where-Object { $known -notcontains $_.Name } | ForEach-Object { $_.Name })
    $verdict = $null
    if ($new.Count -eq 1) { $verdict = (Get-Content -LiteralPath (Join-Path $evidenceDir $new[0]) -Raw | ConvertFrom-Json).verdict.pass }
    [ordered]@{ record = if ($new.Count -eq 1) { $new[0] } else { $null }; exit_code = $code; pass = $verdict }
}

if ($SettleSeconds -gt 0) { Write-Host "Letting the new service settle for $SettleSeconds s..."; Start-Sleep -Seconds $SettleSeconds }
$idle = Invoke-OverheadCheck "after reinstall: $NewBuild, local-only, idle, before E1"

$e1 = [ordered]@{ requested = $false }
$afterE1 = $null
if (-not $SkipE1) {
    $diag = Join-Path $Data 'diagnostics'
    New-Item -ItemType Directory -Force -Path $diag | Out-Null
    $result = Join-Path $diag 'gpu-result.json'
    New-Item -ItemType File -Force -Path (Join-Path $diag 'gpu-request') | Out-Null
    Write-Host "Requested E1 from the service; waiting up to $E1TimeoutSeconds s..."
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while (-not (Test-Path -LiteralPath $result) -and $sw.Elapsed.TotalSeconds -lt $E1TimeoutSeconds) { Start-Sleep -Milliseconds 500 }
    $e1.requested = $true
    if (Test-Path -LiteralPath $result) {
        Start-Sleep -Seconds 1  # the diagnostic thread finishes writing
        $m = Get-Content -LiteralPath $result -Raw | ConvertFrom-Json
        $a = $m.arrangements
        $e1.seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1)
        $e1.service_process_not_run = [bool]$a.service_process.not_run
        $e1.service_child_worker = [ordered]@{ ok = $a.service_child_worker.ok; account = $a.service_child_worker.account; device = $a.service_child_worker.device }
        $e1.session_worker_system_ok = $a.session_worker_system.ok
        $e1.session_worker_user_ok = $a.session_worker_user.ok
    } else {
        $e1.error = "no E1 result within $E1TimeoutSeconds s"
    }
    $afterE1 = Invoke-OverheadCheck "after reinstall: $NewBuild, local-only, after one E1 run"
}

# -- 8. record ------------------------------------------------------------------------------------
$final = Get-ServiceState
$checks = [ordered]@{
    install_verified = $installOk
    idle_overhead_pass = [bool]$idle.pass
    e1_no_cuda_in_service = if ($SkipE1) { $null } else { [bool]($e1.service_process_not_run -and $e1.service_child_worker.ok) }
    after_e1_overhead_pass = if ($SkipE1) { $null } else { [bool]$afterE1.pass }
    same_process_after_install = ($final.pid -eq $after.pid -and $final.state -eq 'Running')
}
$pass = (@($checks.Values | Where-Object { $_ -eq $false }).Count -eq 0)
$evidenceDir = Split-Path (Get-MachineEvidencePath (Join-Path $Repo 'docs\acceptance\data'))
$n = 1
do {
    $suffix = if ($n -eq 1) { '' } else { "-$n" }
    $Out = Join-Path $evidenceDir "i2-reinstall-fixes$suffix.json"
    $n++
} while (Test-Path -LiteralPath $Out)
$record = [ordered]@{
    kind = 'i2-reinstall-fixes'
    note = 'Upgrade of the installed UDCSAgent from c5dd16f (+ cd02387 gpu_probe.py) to the I-2 fixes 1-3 build, local-only, with overhead measured idle and after one E1 run.'
    generated_at = (Get-Date).ToString('o')
    machine = Get-MachineFacts
    old_build = [ordered]@{ build = 'c5dd16f + cd02387 gpu_probe.py'; app_py_sha256 = $OldAppSha; backup = $Backup }
    new_build = [ordered]@{ build = $NewBuild; code_digest = $NewDigest; files = $stageCode.files; installed_digest = $installedCode.digest }
    service = [ordered]@{ before = $before; after_install = $after; at_end = $final }
    helpers_stopped = $helpersStopped
    workloads_before = $workloads
    old_e1_result_moved_to = $movedE1
    settle_seconds = $SettleSeconds
    overhead_idle = $idle
    e1 = $e1
    overhead_after_e1 = $afterE1
    checks = $checks
    verdict = if ($pass) { 'PASS' } else { 'FAIL' }
}
New-Item -ItemType Directory -Force -Path $evidenceDir | Out-Null
$fs = New-Object IO.FileStream($Out, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
try {
    $bytes = (New-Object Text.UTF8Encoding $false).GetBytes(($record | ConvertTo-Json -Depth 8))
    $fs.Write($bytes, 0, $bytes.Length)
} finally { $fs.Dispose() }

foreach ($name in $checks.Keys) {
    $v = $checks[$name]
    $mark = if ($null -eq $v) { 'SKIP' } elseif ($v) { ' OK ' } else { 'FAIL' }
    Write-Host ("[{0}] {1}" -f $mark, $name)
}
Write-Host "verdict: $($record.verdict)"
Write-Host "Recorded: $Out"
Write-Host "Helper: stopped $helpersStopped; it restarts at the next sign-in (or start it from a normal PowerShell)."
Write-Host "Rollback if needed: powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\acceptance\i2_reinstall_fixes.ps1 -Rollback"
if (-not $pass) { exit 1 }
exit 0

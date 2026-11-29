<#
.SYNOPSIS
  I-2 fix 2 check as LocalSystem in session 0: the ENROLLED agent, fix 1 vs fix 2. Elevated.

.DESCRIPTION
  Why not the installed service: UDCSAgent on this PC is local-only (not enrolled). Fix 2
  only changes the controller link, which an unenrolled agent never starts, so a reinstall
  would not exercise it. This check runs the staged builds' real AgentApp, enrolled
  against a local fake controller (127.0.0.1, random port), as SYSTEM in session 0.

  What it does, and nothing else:
    1. refuses unless elevated, the evidence file does not exist yet, no leftover work
       folder or task exists, and each staged build's app.py (and fix 2's gpu_child.py)
       hashes as the commit it claims to be;
    2. copies the two staged builds, the harness and fake_controller.py to an admin-only
       folder under Program Files (SYSTEM never runs code from a user-writable folder);
    3. for each run (fix 1, fix 2, alternating): registers a one-shot scheduled task
       \UDCS\I2-Fix2Check as SYSTEM, starts it, waits for the harness's JSON, removes
       the task. Each run: about 45 s of an enrolled agent with no jobs;
    4. writes docs\acceptance\data\machines\<label>\i2-fix2-localsystem.json, or the next
       free -2, -3, ... name: an earlier record is never overwritten. Then deletes the
       work folder.
  UDCSAgent is never stopped, restarted, reconfigured or reinstalled; its state and pid
  are recorded before and after. No existing evidence file is touched. No reboot.

  Fix 1 is the control: it loads NVML in the agent, so it proves the nvml.dll check can
  see the DLL in this context. Memory is recorded, not gated: the measured process is
  agent + in-process fake controller (as in the interactive measurement), which is not the
  service_overhead metric, and the 80 MiB limit is not applied here.

.EXAMPLE
  # elevated PowerShell, from the repository root:
  .\tools\acceptance\i2_fix2_localsystem_check.ps1
#>
[CmdletBinding()]
param(
    [string]$StageFix1 = "$env:TEMP\udcs-i2check-stage-7409f30",
    [string]$StageFix2 = "$env:TEMP\udcs-i2check-stage-9991e72",
    [ValidateRange(1, 5)][int]$Runs = 2,
    [ValidateRange(60, 900)][int]$RunTimeoutSeconds = 240
)
$ErrorActionPreference = 'Stop'
$Repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
. (Join-Path $PSScriptRoot 'evidence_paths.ps1')
$Service = 'UDCSAgent'
$Work = "$env:ProgramFiles\UDCS\I2Check"
$TaskPath = '\UDCS\'
$TaskName = 'I2-Fix2Check'
$EvidenceDir = Split-Path (Get-MachineEvidencePath (Join-Path $Repo 'docs\acceptance\data'))
# Every run gets its own record; earlier ones (including failed ones) are history and kept.
$Previous = @(Get-ChildItem -LiteralPath $EvidenceDir -Filter 'i2-fix2-localsystem*.json' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
$n = 1
do {
    $suffix = if ($n -eq 1) { '' } else { "-$n" }
    $Out = Join-Path $EvidenceDir "i2-fix2-localsystem$suffix.json"
    $n++
} while (Test-Path -LiteralPath $Out)
# SHA-256 of the file content with CRLF normalised to LF, as committed.
$Builds = [ordered]@{
    '7409f30' = @{ stage = $StageFix1; fix = 1; files = @{
        'site\udcs_agent\app.py' = 'a7e4862eda9714c35c2f7ef47a61e6c159069e69f437ece1b513ccbaa5a1637c' } }
    '9991e72' = @{ stage = $StageFix2; fix = 2; files = @{
        'site\udcs_agent\app.py' = 'b97bdaed9c4f5134c2691559a17d1b5b51dc8c5bc3ea49c093cbac16c9a081b6'
        'site\udcs_agent\discovery\gpu_child.py' = 'd6b932fb873fc209d6a6d269388e6c2ab9b7af2da8dcc64e497bd61fdf6e3330' } }
}

function Get-ContentSha([string]$Path) {
    $text = [IO.File]::ReadAllText($Path) -replace "`r`n", "`n"
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $bytes = $sha.ComputeHash([Text.UTF8Encoding]::new($false).GetBytes($text)) } finally { $sha.Dispose() }
    -join ($bytes | ForEach-Object { $_.ToString('x2') })
}
function Stop-Unchanged([string]$Why) {
    Write-Host "Stopped, nothing changed: $Why" -ForegroundColor Yellow
    exit 2
}
function Test-Build([string]$Root, $Files) {
    foreach ($rel in $Files.Keys) {
        $p = Join-Path $Root $rel
        if (-not (Test-Path -LiteralPath $p)) { return "missing $rel" }
        $h = Get-ContentSha $p
        if ($h -ne $Files[$rel]) { return "$rel hashes $h" }
    }
    return $null
}
function Get-ServiceState {
    $s = Get-CimInstance Win32_Service -Filter "Name='$Service'" -ErrorAction SilentlyContinue
    if (-not $s) { return [ordered]@{ present = $false } }
    [ordered]@{ present = $true; state = $s.State; pid = $s.ProcessId; start_mode = $s.StartMode }
}

# -- preconditions (nothing is changed before all of these hold) ---------------------------
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run from an elevated PowerShell. This script never elevates itself.'
}
if (Test-Path -LiteralPath $Out) { Stop-Unchanged "$Out already exists." }
if (Test-Path -LiteralPath $Work) { Stop-Unchanged "$Work exists (a previous run's leftover?). Inspect and remove it first." }
if (Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Stop-Unchanged "scheduled task $TaskPath$TaskName already exists."
}
foreach ($tag in $Builds.Keys) {
    $b = $Builds[$tag]
    if (-not (Test-Path -LiteralPath (Join-Path $b.stage 'python\python.exe'))) { Stop-Unchanged "no staged build at $($b.stage)." }
    $bad = Test-Build $b.stage $b.files
    if ($bad) { Stop-Unchanged "the stage at $($b.stage) is not build ${tag}: $bad." }
}
$harness = Join-Path $PSScriptRoot 'i2_fix2_harness.py'
$fake = Join-Path $Repo 'node_agent\tests\fake_controller.py'
foreach ($f in $harness, $fake) { if (-not (Test-Path -LiteralPath $f)) { Stop-Unchanged "missing $f." } }
$serviceBefore = Get-ServiceState
$scheduler = New-Object -ComObject Schedule.Service
$scheduler.Connect()
$hadTaskFolder = $true
try { $null = $scheduler.GetFolder('\UDCS') } catch { $hadTaskFolder = $false }

# -- work folder: admin-only (inherits Program Files' ACL) --------------------------------
$results = @()
try {
    New-Item -ItemType Directory -Force -Path (Join-Path $Work 'harness'), (Join-Path $Work 'out') | Out-Null
    Copy-Item -LiteralPath $harness, $fake -Destination (Join-Path $Work 'harness')
    foreach ($tag in $Builds.Keys) {
        robocopy $Builds[$tag].stage (Join-Path $Work $tag) /MIR /NFL /NDL /NJH /NJS /NP | Out-Null
        if ($LASTEXITCODE -ge 8) { throw "robocopy of $tag failed ($LASTEXITCODE)" }
        $bad = Test-Build (Join-Path $Work $tag) $Builds[$tag].files  # verify the copy SYSTEM will run
        if ($bad) { throw "the copied $tag build does not verify: $bad" }
    }
    $harnessSha = Get-ContentSha (Join-Path $Work 'harness\i2_fix2_harness.py')
    $fakeSha = Get-ContentSha (Join-Path $Work 'harness\fake_controller.py')

    $principalSys = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -MultipleInstances IgnoreNew -Priority 4
    $order = foreach ($i in 1..$Runs) { foreach ($tag in $Builds.Keys) { , @($tag, $i) } }
    foreach ($item in $order) {
        $tag, $i = $item
        $outFile = Join-Path $Work "out\$tag-$i.json"
        $python = Join-Path $Work "$tag\python\python.exe"
        $argLine = '-I -B "{0}" "{1}" "{2}" "{3}" {4}' -f (Join-Path $Work 'harness\i2_fix2_harness.py'), (Join-Path $Work $tag), (Join-Path $Work 'harness'), $outFile, $tag
        $action = New-ScheduledTaskAction -Execute $python -Argument $argLine
        Register-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Action $action -Principal $principalSys -Settings $settings | Out-Null
        try {
            Write-Host ("run {0}/{1}: fix {2} ({3}) as SYSTEM..." -f $i, $Runs, $Builds[$tag].fix, $tag)
            Start-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName
            $sw = [Diagnostics.Stopwatch]::StartNew()
            while (-not (Test-Path -LiteralPath $outFile) -and $sw.Elapsed.TotalSeconds -lt $RunTimeoutSeconds) { Start-Sleep -Milliseconds 500 }
            if (Test-Path -LiteralPath $outFile) {
                $r = Get-Content -LiteralPath $outFile -Raw | ConvertFrom-Json
            } else {
                Stop-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
                $last = (Get-ScheduledTaskInfo -TaskPath $TaskPath -TaskName $TaskName).LastTaskResult
                $r = [pscustomobject]@{ tag = $tag; error = "no result within $RunTimeoutSeconds s (task result $last)" }
            }
            $r | Add-Member -NotePropertyName run -NotePropertyValue $i -Force
            $r | Add-Member -NotePropertyName run_seconds -NotePropertyValue ([math]::Round($sw.Elapsed.TotalSeconds, 1)) -Force
            $results += $r
            if ($r.error) { Write-Host "  error: $($r.error)" -ForegroundColor Red }
        } finally {
            Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Confirm:$false
        }
        Start-Sleep -Seconds 3  # let the previous python exit fully before the next run
    }
} finally {
    if (Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Confirm:$false
    }
    if (-not $hadTaskFolder) {  # remove the \UDCS\ task folder only if this script created it
        try { $scheduler.GetFolder('\').DeleteFolder('UDCS', 0) } catch { Write-Warning "could not remove task folder \UDCS\: $_" }
    }
    if (Test-Path -LiteralPath $Work) {
        cmd /c rd /s /q "`"$Work`"" | Out-Null  # rd, not Remove-Item -Recurse (I-5: junctions)
        if (Test-Path -LiteralPath $Work) { Write-Warning "could not remove $Work; remove it by hand." }
    }
}
$serviceAfter = Get-ServiceState

# -- checks -------------------------------------------------------------------------------------
$fix1 = @($results | Where-Object { $_.tag -eq '7409f30' })
$fix2 = @($results | Where-Object { $_.tag -eq '9991e72' })
$ok = @($results | Where-Object { -not $_.error })
function All($set, [scriptblock]$test) { ($set.Count -gt 0) -and (@($set | Where-Object { -not (& $test $_) }).Count -eq 0) }

$checks = [ordered]@{}
$checks.all_runs_completed = [ordered]@{ pass = ($ok.Count -eq $results.Count -and $results.Count -eq 2 * $Runs)
    detail = [ordered]@{ expected = 2 * $Runs; completed = $ok.Count; errors = @($results | Where-Object { $_.error } | ForEach-Object { "$($_.tag) run $($_.run): $($_.error)" }) } }
$checks.context_localsystem_session0 = [ordered]@{ pass = (All $ok { param($r) $r.identity.local_system -and $r.identity.session_id -eq 0 })
    detail = @($ok | ForEach-Object { "$($_.tag) run $($_.run): local_system=$($_.identity.local_system) session=$($_.identity.session_id)" }) }
$checks.control_fix1_loads_nvml = [ordered]@{ pass = (All $fix1 { param($r) -not $r.error -and $r.nvml_dll_loaded })
    detail = 'fix 1 loads NVML in the agent: proves the nvml.dll check sees the DLL in this context' }
$checks.fix2_no_nvml_in_agent = [ordered]@{ pass = (All $fix2 { param($r) -not $r.error -and -not $r.nvml_dll_loaded -and -not $r.pynvml_imported -and -not $r.nvml_dll_loaded_after_probe -and -not $r.pynvml_imported_after_probe })
    detail = 'nvml.dll not loaded and pynvml not imported in the agent process, during the run and after a direct child probe' }
$checks.fix2_child_probe_as_system = [ordered]@{ pass = (All $fix2 { param($r) $r.direct_probe.ok -and @($r.direct_probe.gpus).Count -ge 1 })
    detail = @($fix2 | ForEach-Object { "run $($_.run): ok=$($_.direct_probe.ok) gpus=$((@($_.direct_probe.gpus) | ForEach-Object { $_.name }) -join ', ') seconds=$($_.direct_probe.seconds) error=$($_.direct_probe.error)" }) }
$checks.fix2_inventory_from_child = [ordered]@{ pass = (All $fix2 { param($r) @($r.inventories).Count -ge 1 -and (@($r.inventories | Where-Object { $_ -ne @($r.direct_probe.gpus).Count }).Count -eq 0) -and (@($r.inventory_errors | Where-Object { $_ }).Count -eq 0) })
    detail = 'the controller received inventories whose GPU count equals the direct probe, with no gpu_discovery_error' }
$checks.fix2_link_and_pdh_alive = [ordered]@{ pass = (All $fix2 { param($r) $r.heartbeats -ge 5 -and @($r.usage_gpus).Count -ge 1 -and @($r.unknown_requests).Count -eq 0 })
    detail = 'at least 5 heartbeats with PDH usage.gpus present; no unexpected requests' }
# A console program started without a console (a SYSTEM task) gets its own conhost.exe as a
# child; that one is expected. Anything else alive after stop or after the probe is a leftover.
function Test-OnlyOwnConhost($r, [string]$field) {
    if ($r.PSObject.Properties.Name -notcontains $field) { return $false }
    @($r.$field | Where-Object { $_ -and -not ($_.name -eq 'conhost.exe' -and $_.parent_is_self) }).Count -eq 0
}
function Get-ChildNames($list) {
    $names = foreach ($c in @($list)) {
        if (-not $c) { continue }
        if ($c.parent_is_self) { [string]$c.name } else { [string]$c.name + ' (not own)' }
    }
    @($names) -join ', '
}
$checks.fix2_no_leftover_children = [ordered]@{
    pass = (All $fix2 { param($r) -not $r.error -and (Test-OnlyOwnConhost $r 'children_after_stop') -and (Test-OnlyOwnConhost $r 'children_after_probe') })
    detail = @(foreach ($r in $ok) {
        $r.tag + ' run ' + $r.run + ': after stop [' + (Get-ChildNames $r.children_after_stop) + '] after probe [' + (Get-ChildNames $r.children_after_probe) + ']'
    }) }
$sameService = (($serviceBefore | ConvertTo-Json -Compress) -eq ($serviceAfter | ConvertTo-Json -Compress))
$checks.installed_service_untouched = [ordered]@{ pass = $sameService; detail = [ordered]@{ before = $serviceBefore; after = $serviceAfter } }

function Get-Band($set, [string]$field) {
    if ($set.Count -eq 0) { return $null }
    $lo = ($set | ForEach-Object { ($_.$field)[0] } | Measure-Object -Minimum).Minimum
    $hi = ($set | ForEach-Object { ($_.$field)[1] } | Measure-Object -Maximum).Maximum
    @($lo, $hi)
}
$okFix1 = @($fix1 | Where-Object { -not $_.error }); $okFix2 = @($fix2 | Where-Object { -not $_.error })
$memory = [ordered]@{
    note = 'Recorded, not gated. Process = agent + in-process fake controller (not the service_overhead metric).'
    fix1_ws_mib = Get-Band $okFix1 'ws_mib_min_max'; fix1_private_mib = Get-Band $okFix1 'private_mib_min_max'
    fix2_ws_mib = Get-Band $okFix2 'ws_mib_min_max'; fix2_private_mib = Get-Band $okFix2 'private_mib_min_max'
    interactive_reference = 'session 1, same harness and stages, 2026-11-29: fix 1 ws 90.9-92.2 / private 64.5-65.8; fix 2 ws 58.1-59.3 / private 38.2-39.0'
}
$pass = (@($checks.Values | Where-Object { -not $_.pass }).Count -eq 0)

$record = [ordered]@{
    kind = 'i2-fix2-localsystem'
    note = 'I-2 fix 2 validated as LocalSystem in session 0 with an ENROLLED agent (staged builds, local fake controller, one-shot SYSTEM scheduled task). Not the installed service: UDCSAgent is local-only and was not changed. Not a service-control-manager process: no service SID, no SCM wrapper.'
    generated_at = (Get-Date).ToString('o')
    previous_records = $Previous
    machine = Get-MachineFacts
    builds = [ordered]@{
        '7409f30' = [ordered]@{ fix = 1; verified = $Builds['7409f30'].files }
        '9991e72' = [ordered]@{ fix = 2; verified = $Builds['9991e72'].files }
        harness_sha256 = $harnessSha; fake_controller_sha256 = $fakeSha
    }
    runs = $results
    memory = $memory
    checks = $checks
    verdict = if ($pass) { 'PASS' } else { 'FAIL' }
}
New-Item -ItemType Directory -Force -Path (Split-Path $Out) | Out-Null
$fs = New-Object IO.FileStream($Out, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
try {
    $bytes = (New-Object Text.UTF8Encoding $false).GetBytes(($record | ConvertTo-Json -Depth 12))
    $fs.Write($bytes, 0, $bytes.Length)
} finally { $fs.Dispose() }

foreach ($name in $checks.Keys) {
    $mark = if ($checks[$name].pass) { ' OK ' } else { 'FAIL' }
    Write-Host ("[{0}] {1}" -f $mark, $name)
}
Write-Host ("memory (MiB)  fix 1: ws {0} private {1}   fix 2: ws {2} private {3}" -f ($memory.fix1_ws_mib -join '-'), ($memory.fix1_private_mib -join '-'), ($memory.fix2_ws_mib -join '-'), ($memory.fix2_private_mib -join '-'))
Write-Host "verdict: $($record.verdict)"
Write-Host "Recorded: $Out"
if (-not $pass) { exit 1 }

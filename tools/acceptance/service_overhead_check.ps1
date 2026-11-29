<#
.SYNOPSIS
  Read-only overhead measurement of the RUNNING UDCSAgent service against budget B6.
  Elevated (the service's modules and CPU time are only readable by an administrator).

.DESCRIPTION
  Samples the installed service for -Seconds (default 300, every 2 s) with overhead.ps1,
  records its configuration (enrolled or local-only, nvml.dll / nvcuda.dll loaded, last
  E1 result, uptime, installed build), and writes
  docs\acceptance\data\machines\<label>\service-overhead.json, or the next free -2, -3, ...
  name: an earlier record is never overwritten.

  It never stops, restarts, reconfigures or reinstalls the service, and changes no file
  outside that one new record. If the service's process changes during the window (a
  crash restart), the measurement is recorded as invalid.

  B6: working set max <= 80 MiB over the window, CPU <= 0.5% of one core on average,
  0 listening endpoints, and a known configuration. Private bytes are recorded, not gated.

.EXAMPLE
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\acceptance\service_overhead_check.ps1
#>
[CmdletBinding()]
param(
    [ValidateRange(30, 3600)][int]$Seconds = 300,
    [ValidateRange(1, 60)][int]$IntervalSeconds = 2,
    [string]$Note = ''
)
$ErrorActionPreference = 'Stop'
$Repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
. (Join-Path $PSScriptRoot 'evidence_paths.ps1')
. (Join-Path $PSScriptRoot 'overhead.ps1')
$Service = 'UDCSAgent'
$Install = "$env:ProgramFiles\UDCS\Agent"
$Data = "$env:ProgramData\UDCS\agent"

function Stop-Unchanged([string]$Why) {
    Write-Host "Stopped, nothing recorded: $Why" -ForegroundColor Yellow
    exit 2
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run from an elevated PowerShell. This script never elevates itself.'
}
if ($Note.Length -gt 300 -or $Note -match '[^\x20-\x7E]') { Stop-Unchanged '-Note must be at most 300 printable ASCII characters.' }
$before = Get-CimInstance Win32_Service -Filter "Name='$Service'"
if (-not $before -or $before.State -ne 'Running' -or -not $before.ProcessId) { Stop-Unchanged 'UDCSAgent is not running.' }

$EvidenceDir = Split-Path (Get-MachineEvidencePath (Join-Path $Repo 'docs\acceptance\data'))
$n = 1
do {
    $suffix = if ($n -eq 1) { '' } else { "-$n" }
    $Out = Join-Path $EvidenceDir "service-overhead$suffix.json"
    $n++
} while (Test-Path -LiteralPath $Out)

Write-Host ("Measuring UDCSAgent (pid {0}) for {1} s, read-only..." -f $before.ProcessId, $Seconds)
$m = Measure-AgentOverhead -ProcessId $before.ProcessId -DataDir $Data -InstallDir $Install -Seconds $Seconds -IntervalSeconds $IntervalSeconds
$after = Get-CimInstance Win32_Service -Filter "Name='$Service'"
$samePid = ($after -and $after.ProcessId -eq $before.ProcessId -and $after.State -eq 'Running')
$verdict = Test-OverheadBudget $m
if (-not $samePid) { $verdict.pass = $false; $verdict.failures += 'the service process changed during the window' }

$record = [ordered]@{
    kind = 'service-overhead'
    note = 'Read-only measurement of the running UDCSAgent against budget B6 (tools/acceptance/overhead.ps1). The service was not changed.'
    operator_note = $Note
    generated_at = (Get-Date).ToString('o')
    machine = Get-MachineFacts
    service = [ordered]@{ pid = $before.ProcessId; account = $before.StartName; start_mode = $before.StartMode; same_process_throughout = $samePid }
    measurement = $m
    verdict = $verdict
}
New-Item -ItemType Directory -Force -Path $EvidenceDir | Out-Null
$fs = New-Object IO.FileStream($Out, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
try {
    $bytes = (New-Object Text.UTF8Encoding $false).GetBytes(($record | ConvertTo-Json -Depth 8))
    $fs.Write($bytes, 0, $bytes.Length)
} finally { $fs.Dispose() }

$c = $m.configuration
Write-Host ("working set MiB  min {0}  median {1}  p95 {2}  max {3}" -f $m.working_set_mib.min, $m.working_set_mib.median, $m.working_set_mib.p95, $m.working_set_mib.max)
Write-Host ("private MiB      min {0}  median {1}  p95 {2}  max {3}" -f $m.private_mib.min, $m.private_mib.median, $m.private_mib.p95, $m.private_mib.max)
Write-Host ("CPU {0}% of one core; listening tcp {1} udp {2}; {3} samples over {4} s (gap s min {5} median {6} max {7})" -f $m.cpu_percent_one_core, $m.listening.tcp, $m.listening.udp, $m.samples, $m.window_seconds, $m.sample_gap_seconds.min, $m.sample_gap_seconds.median, $m.sample_gap_seconds.max)
Write-Host ("configuration: enrolled={0} nvml={1} nvcuda={2} e1_result={3} e1_service_process_not_run={4} uptime_s={5}" -f $c.enrolled, $c.nvml_loaded, $c.nvcuda_loaded, $c.e1_result_present, $c.e1_service_process_not_run, $c.uptime_seconds)
Write-Host ("installed build: gpu_child (fix 2)={0} e1 in-process CUDA removed (fix 3)={1}" -f $c.build.gpu_child_present, $c.build.e1_in_process_cuda_removed)
foreach ($f in $verdict.failures) { Write-Host "  - $f" -ForegroundColor Red }
Write-Host ("verdict: {0}" -f $(if ($verdict.pass) { 'PASS' } else { 'FAIL' }))
Write-Host "Recorded: $Out"
if (-not $verdict.pass) { exit 1 }

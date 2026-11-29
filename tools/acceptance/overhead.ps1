# Shared by the acceptance scripts (dot-source it). Read-only: nothing here writes, and
# nothing here changes the measured process.
#
# Budget B6 (docs/architecture/node-operating-model.md): the agent's own idle overhead is
# at most 80 MiB RSS, at most 0.5% of one core on average, with 0 open listening ports.
# I-2 (DEVELOPMENT_STATUS.md) showed that one working-set sample without its configuration
# cannot explain a result, so a measurement here is:
#   - a window of samples (working set and private bytes: min, median, p95, max), CPU
#     averaged over the whole window, threads and handles;
#   - the configuration it was taken in: enrolled or local-only, nvml.dll / nvcuda.dll
#     loaded in the process, the last E1 result, uptime, and which agent build is installed.
# Gate: the MAXIMUM working set over the window (stricter than one sample), CPU as percent
# of ONE core, listening ports, and a known configuration. Private bytes are recorded but
# not gated: B6 states RSS. Workload processes are separate processes and not included.

$script:OverheadBudget = [ordered]@{ max_working_set_mib = 80; max_cpu_percent_one_core = 0.5; max_listening = 0 }

function Get-Percentile([double[]]$Values, [double]$P) {
    # Nearest rank on the sorted values; $P in (0, 100].
    $sorted = @($Values | Sort-Object)
    $rank = [math]::Ceiling($P / 100 * $sorted.Count)
    $sorted[[math]::Max(0, $rank - 1)]
}

function Get-Median([double[]]$Values) {
    $sorted = @($Values | Sort-Object)
    $n = $sorted.Count
    if ($n % 2 -eq 1) { return $sorted[($n - 1) / 2] }
    ($sorted[$n / 2 - 1] + $sorted[$n / 2]) / 2
}

function Get-Band([double[]]$Values) {
    [ordered]@{
        min = [math]::Round(($Values | Measure-Object -Minimum).Minimum, 1)
        median = [math]::Round((Get-Median $Values), 1)
        p95 = [math]::Round((Get-Percentile $Values 95), 1)
        max = [math]::Round(($Values | Measure-Object -Maximum).Maximum, 1)
    }
}

function Get-ContentSha256([string]$Path) {
    # SHA-256 of the content with CRLF normalised to LF (matches the committed file).
    $text = [IO.File]::ReadAllText($Path) -replace "`r`n", "`n"
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $bytes = $sha.ComputeHash([Text.UTF8Encoding]::new($false).GetBytes($text)) } finally { $sha.Dispose() }
    -join ($bytes | ForEach-Object { $_.ToString('x2') })
}

function Get-AgentConfiguration([int]$ProcessId, [string]$DataDir, [string]$InstallDir) {
    $modules = $null
    try {
        $modules = @(Get-Process -Id $ProcessId -Module -ErrorAction Stop | ForEach-Object { $_.ModuleName.ToLowerInvariant() })
    } catch {
        $modules = $null  # another account's process without elevation: unknown, not "absent"
    }
    $config = [ordered]@{
        modules_readable = ($null -ne $modules)
        nvml_loaded = if ($null -ne $modules) { $modules -contains 'nvml.dll' } else { $null }
        nvcuda_loaded = if ($null -ne $modules) { $modules -contains 'nvcuda.dll' } else { $null }
        enrolled = $null
        e1_result_present = $null
        e1_service_process_not_run = $null
        uptime_seconds = $null
        build = $null
    }
    try {
        $config.uptime_seconds = [math]::Round(((Get-Date) - (Get-Process -Id $ProcessId -ErrorAction Stop).StartTime).TotalSeconds)
    } catch { $config.uptime_seconds = $null }
    if ($DataDir) {
        # Enrolled = the node holds a credential. Neither the controller URL nor the
        # credential is read or recorded.
        $config.enrolled = Test-Path -LiteralPath (Join-Path $DataDir 'node-credential.bin')
        $e1 = Join-Path $DataDir 'diagnostics\gpu-result.json'
        $config.e1_result_present = Test-Path -LiteralPath $e1
        if ($config.e1_result_present) {
            try {
                $matrix = Get-Content -LiteralPath $e1 -Raw | ConvertFrom-Json
                $config.e1_service_process_not_run = [bool]$matrix.arrangements.service_process.not_run
            } catch { $config.e1_service_process_not_run = $null }
        }
    }
    if ($InstallDir) {
        $site = Join-Path $InstallDir 'site\udcs_agent'
        $app = Join-Path $site 'app.py'
        $matrixPy = Join-Path $site 'diagnostics\gpu_matrix.py'
        $config.build = [ordered]@{
            app_py_sha256 = if (Test-Path -LiteralPath $app) { Get-ContentSha256 $app } else { $null }
            gpu_child_present = Test-Path -LiteralPath (Join-Path $site 'discovery\gpu_child.py')        # I-2 fix 2
            e1_in_process_cuda_removed = (Test-Path -LiteralPath $matrixPy) -and [bool](Select-String -LiteralPath $matrixPy -SimpleMatch 'SERVICE_PROCESS_NOT_RUN' -Quiet)  # I-2 fix 3
        }
    }
    $config
}

function Get-SleepMilliseconds([double]$IntervalSeconds, [double]$RemainingSeconds) {
    # [double] on purpose: [math]::Min([int]2, 0.36) picks Math.Min(Int32, Int32) and
    # returns 0, which made the last half second of a window a busy loop of extra samples
    # (2026-11-29 baseline: 203 samples in 300 s at a 2 s interval).
    [int](1000 * [math]::Min($IntervalSeconds, [math]::Max(0.1, $RemainingSeconds)))
}

function Get-CpuSeconds([Diagnostics.Process]$Process) {
    # $null when the CPU time cannot be read (another account's process, unelevated).
    try { $Process.get_TotalProcessorTime().TotalSeconds } catch { $null }
}

function Test-ProcessExited([Diagnostics.Process]$Process) {
    # get_HasExited() needs a handle that an unelevated caller cannot open on another
    # account's process (access denied); fall back to asking whether the pid still exists.
    try { return [bool]$Process.get_HasExited() } catch {
        return ($null -eq (Get-Process -Id $Process.Id -ErrorAction SilentlyContinue))
    }
}

function Measure-AgentOverhead {
    <#
      Samples one process for -Seconds (every -IntervalSeconds) and records its
      configuration. Never changes the process. Returns an ordered dictionary; if the
      process exits during the window, 'error' is set and the samples so far are kept.
    #>
    param(
        [Parameter(Mandatory = $true)][int]$ProcessId,
        [string]$DataDir,
        [string]$InstallDir,
        [ValidateRange(2, 3600)][int]$Seconds = 120,
        [ValidateRange(1, 60)][int]$IntervalSeconds = 2
    )
    $process = [Diagnostics.Process]::GetProcessById($ProcessId)
    $ws = New-Object System.Collections.Generic.List[double]
    $priv = New-Object System.Collections.Generic.List[double]
    $threads = New-Object System.Collections.Generic.List[double]
    $handles = New-Object System.Collections.Generic.List[double]
    $at = New-Object System.Collections.Generic.List[double]
    $error_ = $null
    # Getter METHODS, not properties: PowerShell turns a property getter's exception (e.g.
    # access denied on another account's process) into $null, which read as 0% CPU.
    $cpuStart = Get-CpuSeconds $process
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $cpuEnd = $cpuStart
    while ($true) {
        $process.Refresh()
        if (Test-ProcessExited $process) { $error_ = 'the process exited during the measurement window'; break }
        $at.Add($clock.Elapsed.TotalSeconds)
        $ws.Add($process.get_WorkingSet64() / 1MB)
        $priv.Add($process.get_PrivateMemorySize64() / 1MB)
        $threads.Add($process.get_Threads().Count)
        $handles.Add($process.get_HandleCount())
        if ($null -ne $cpuStart) { $cpuEnd = Get-CpuSeconds $process }
        if ($clock.Elapsed.TotalSeconds -ge $Seconds) { break }
        Start-Sleep -Milliseconds (Get-SleepMilliseconds $IntervalSeconds ($Seconds - $clock.Elapsed.TotalSeconds))
    }
    $wall = $clock.Elapsed.TotalSeconds
    $gaps = @(for ($k = 1; $k -lt $at.Count; $k++) { $at[$k] - $at[$k - 1] })
    if ($null -eq $cpuStart -and -not $error_) { $error_ = "the process's CPU time is not readable (run elevated)" }
    $listen = @(Get-NetTCPConnection -OwningProcess $ProcessId -State Listen -ErrorAction SilentlyContinue)
    $udp = @(Get-NetUDPEndpoint -OwningProcess $ProcessId -ErrorAction SilentlyContinue)
    $result = [ordered]@{
        process_id = $ProcessId
        window_seconds = [math]::Round($wall, 1)
        interval_seconds = $IntervalSeconds
        samples = $ws.Count
        sample_gap_seconds = if ($gaps.Count) { [ordered]@{
                min = [math]::Round(($gaps | Measure-Object -Minimum).Minimum, 3)
                median = [math]::Round((Get-Median $gaps), 3)
                max = [math]::Round(($gaps | Measure-Object -Maximum).Maximum, 3) } } else { $null }
        working_set_mib = if ($ws.Count) { Get-Band $ws.ToArray() } else { $null }
        private_mib = if ($priv.Count) { Get-Band $priv.ToArray() } else { $null }
        threads_median = if ($threads.Count) { Get-Median $threads.ToArray() } else { $null }
        handles_median = if ($handles.Count) { Get-Median $handles.ToArray() } else { $null }
        cpu_percent_one_core = if ($wall -gt 0 -and $null -ne $cpuStart -and $null -ne $cpuEnd) { [math]::Round(($cpuEnd - $cpuStart) / $wall * 100, 3) } else { $null }
        listening = [ordered]@{ tcp = $listen.Count; udp = $udp.Count }
        configuration = Get-AgentConfiguration $ProcessId $DataDir $InstallDir
        error = $error_
    }
    $result
}

function Test-OverheadBudget($Measurement) {
    <# B6 against one measurement. Returns [ordered]@{ pass; failures; budget }. #>
    $b = $script:OverheadBudget
    $failures = New-Object System.Collections.Generic.List[string]
    if ($Measurement.error) { $failures.Add([string]$Measurement.error) }
    if (-not $Measurement.working_set_mib) { $failures.Add('no samples') }
    elseif ($Measurement.working_set_mib.max -gt $b.max_working_set_mib) {
        $failures.Add("working set max $($Measurement.working_set_mib.max) MiB > $($b.max_working_set_mib) MiB")
    }
    if ($null -eq $Measurement.cpu_percent_one_core) { $failures.Add('no CPU reading') }
    elseif ($Measurement.cpu_percent_one_core -gt $b.max_cpu_percent_one_core) {
        $failures.Add("CPU $($Measurement.cpu_percent_one_core)% of one core > $($b.max_cpu_percent_one_core)%")
    }
    $listening = [int]$Measurement.listening.tcp + [int]$Measurement.listening.udp
    if ($listening -gt $b.max_listening) { $failures.Add("$listening listening endpoint(s) > $($b.max_listening)") }
    if (-not $Measurement.configuration.modules_readable) {
        $failures.Add('configuration unknown: the process modules could not be read (run elevated)')
    }
    [ordered]@{ pass = ($failures.Count -eq 0); failures = @($failures); budget = $b }
}

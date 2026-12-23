<#
.SYNOPSIS
  Read-only survey of a lab PC for UDCS: the facts the open gates need (ADR 0001 gate 2,
  ADR 0004 open item 1, ADR 0005 / M6c readiness). Changes nothing. Records no host name,
  user name, IP address or SID. Elevation is optional (a few items read more when elevated).

    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\lab_pc_survey.ps1

  Writes lab-pc-survey-<yyyyMMdd-HHmmss>.json next to this script (e.g. on the USB stick).
#>
$ErrorActionPreference = 'Continue'
Set-StrictMode -Version 2.0

function Try-Get([scriptblock]$body) {
    try { return & $body } catch { return [ordered]@{ error = $_.Exception.GetType().Name } }
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'

$survey = [ordered]@{
    kind = 'lab-pc-survey'
    schema = 1
    generated_utc = (Get-Date).ToUniversalTime().ToString('o')
    elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    windows = [ordered]@{
        caption = [string]$os.Caption
        edition_id = [string]$cv.EditionID
        display_version = [string]$cv.DisplayVersion
        build = [Environment]::OSVersion.Version.ToString()
        ubr = [string]$cv.UBR
        domain_joined = [bool]$cs.PartOfDomain
        azure_ad_joined = Try-Get { [bool]((& dsregcmd.exe /status 2>$null) -match 'AzureAdJoined\s*:\s*YES') }
    }
    hardware = [ordered]@{
        cpu = (@(Get-CimInstance Win32_Processor) | ForEach-Object { $_.Name.Trim() }) -join '; '
        logical_cpus = [int](@(Get-CimInstance Win32_Processor) | Measure-Object NumberOfLogicalProcessors -Sum).Sum
        ram_gib = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
        gpus = @(Get-CimInstance Win32_VideoController | ForEach-Object { "$($_.Name) ($($_.DriverVersion))" })
    }
    reboot_restore = [ordered]@{
        deep_freeze_service = [bool](Get-Service -Name 'DFServ' -ErrorAction SilentlyContinue)
        other_restore_services = @(Get-Service -ErrorAction SilentlyContinue | Where-Object {
            $_.Name -match 'Reboot.?Restore|Shadow.?Defender|Faronics|Rollback|Drive.?Vaccine|Centurion' } |
            ForEach-Object { [string]$_.Name })
    }
    application_control = [ordered]@{
        applocker = Try-Get {
            $p = [xml](Get-AppLockerPolicy -Effective -Xml)
            [ordered]@{ rule_collections = @($p.AppLockerPolicy.RuleCollection | Where-Object { $_.ChildNodes.Count -gt 0 } |
                ForEach-Object { "$($_.Type):$($_.EnforcementMode)" }) }
        }
        wdac = Try-Get {
            $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop
            [ordered]@{ user_mode_ci = [int]$dg.UsermodeCodeIntegrityPolicyEnforcementStatus; kernel_ci = [int]$dg.CodeIntegrityPolicyEnforcementStatus }
        }
        powershell_language_mode = [string]$ExecutionContext.SessionState.LanguageMode
        execution_policy = [string](Get-ExecutionPolicy)
    }
    network = [ordered]@{
        categories = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.NetworkCategory })
        firewall_profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction SilentlyContinue | ForEach-Object {
            [ordered]@{ name = [string]$_.Name; enabled = [string]$_.Enabled; default_inbound = [string]$_.DefaultInboundAction
                        default_outbound = [string]$_.DefaultOutboundAction; allow_local_rules = [string]$_.AllowLocalFirewallRules } })
        firewall_service = [string](Get-Service mpssvc -ErrorAction SilentlyContinue).Status
        dynamic_tcp = Try-Get { $t = Get-NetTCPSetting | Where-Object { $_.DynamicPortRangeStartPort } | Select-Object -First 1
            [ordered]@{ start = [int]$t.DynamicPortRangeStartPort; count = [int]$t.DynamicPortRangeNumberOfPorts } }
        ipv4_prefix_lengths = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.AddressState -eq 'Preferred' -and $_.IPAddress -notlike '127.*' } | ForEach-Object { [int]$_.PrefixLength })
        address_classes = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.AddressState -eq 'Preferred' -and $_.IPAddress -notlike '127.*' } | ForEach-Object {
                $o = [int[]]($_.IPAddress -split '\.')
                if ($o[0] -eq 10 -or ($o[0] -eq 172 -and $o[1] -ge 16 -and $o[1] -le 31) -or ($o[0] -eq 192 -and $o[1] -eq 168)) { 'rfc1918' }
                elseif ($o[0] -eq 100 -and $o[1] -ge 64 -and $o[1] -le 127) { 'cgnat' }
                elseif ($o[0] -eq 169 -and $o[1] -eq 254) { 'link-local' } else { 'public' } })
    }
    accounts_and_power = [ordered]@{
        local_users_count = Try-Get { @(Get-LocalUser).Count }
        active_power_plan = Try-Get { ((& powercfg.exe /getactivescheme) -replace '^.*\(', '' -replace '\).*$', '') }
    }
    udcs = [ordered]@{
        service = Try-Get { $s = Get-CimInstance Win32_Service -Filter "Name='UDCSAgent'"
            if ($s) { [ordered]@{ state = [string]$s.State; account = [string]$s.StartName; start_mode = [string]$s.StartMode } } else { $null } }
        msi_registered = Try-Get { $i = New-Object -ComObject WindowsInstaller.Installer
            @($i.RelatedProducts('{5B8BB01A-7170-4321-AE56-7C71185048A1}')).Count -gt 0 }
        helper_registered = [bool](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'UDCSSessionHelper' -ErrorAction SilentlyContinue)
    }
}

$out = Join-Path $PSScriptRoot ('lab-pc-survey-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.json')
$survey | ConvertTo-Json -Depth 8 | Set-Content -Path $out -Encoding UTF8
Write-Host "Written: $out"
Write-Host ('Windows {0} {1} build {2}; domain {3}; Deep Freeze {4}; network {5}; UDCS service {6}' -f
    $survey.windows.edition_id, $survey.windows.display_version, $survey.windows.build, $survey.windows.domain_joined,
    $survey.reboot_restore.deep_freeze_service, ($survey.network.categories -join ','),
    $(if ($survey.udcs.service -and $survey.udcs.service -is [System.Collections.IDictionary] -and $survey.udcs.service.Contains('state')) { $survey.udcs.service.state } else { 'not installed' }))

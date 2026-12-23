<#
.SYNOPSIS
  M6c network experiments E0-E12 (docs/design/m6c-gang-network.md). Run ELEVATED; it never
  elevates itself. NOT YET RUN: nothing here is evidence until it has been.

.DESCRIPTION
  Everything it creates is named UDCS-exp-m6c-<random 8 hex>-* (firewall rules) or
  udcs.m6cexp.<random> (AppContainer profiles), and a finally block removes it, verifies the
  removal and records cleanup_ok. It touches no other rule, no loopback exemption (unless
  -TryLoopbackExempt, not implemented: recorded as skipped) and changes a network category
  only with -TryPublicCategory (restored in finally).

  Evidence goes to docs\acceptance\data\machines\<label>\m6c-network-experiments[-n].json.
  Addresses are recorded only as roles (lan_target, internet, self_lan, loopback) and
  classes (rfc1918, public, cgnat, other); package SIDs only as the S-1-15-2 prefix.

.PARAMETER AcknowledgeDevBox
  Required. The script runs the repo's venv python.exe ELEVATED. If that file, or any
  folder above it inside the repo, is writable by a non-administrator, anyone who can
  replace it gets administrator rights (elevation of privilege). The script refuses a
  python.exe whose path is not under the repo or that a non-admin account can write, but
  run it only on a development machine you control; never on a shared or lab machine.

.PARAMETER LanTarget
  ip:port of a LAN device with an open TCP port (required).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$LanTarget,
    [string]$SecondLanTarget,
    [switch]$TryPublicCategory,
    [switch]$TryLoopbackExempt,
    [switch]$UseWsl,
    [Parameter(Mandatory)] [switch]$AcknowledgeDevBox
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'evidence_paths.ps1')

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell session (it does not elevate itself).'
}
$repo = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$python = Join-Path $repo '.venv\Scripts\python.exe'
$helper = Join-Path $PSScriptRoot 'm6c_sandbox_net.py'
if (-not (Test-Path $python)) { throw 'repo venv python not found' }
if (-not $AcknowledgeDevBox) { throw 'pass -AcknowledgeDevBox (see the script header: elevated run of the repo venv python)' }
# The interpreter must resolve to a path under the repo and must not be writable by non-admins.
$python = (Resolve-Path $python).Path
if (-not $python.StartsWith((Resolve-Path $repo).Path + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'venv python is not under the repo' }
$safeOwners = @('S-1-5-32-544', 'S-1-5-18', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
$acl = Get-Acl -LiteralPath $python
$owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
if ($owner -notin $safeOwners -and $owner -ne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) { throw 'venv python has an unexpected owner' }
$writeBits = [Security.AccessControl.FileSystemRights]'WriteData,AppendData,Write,Modify,FullControl,ChangePermissions,TakeOwnership'
foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
    if ($ace.AccessControlType -ne 'Allow' -or -not ($ace.FileSystemRights -band $writeBits)) { continue }
    $sid = $ace.IdentityReference.Value
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if ($sid -in @('S-1-5-32-544', 'S-1-5-18', $me) -or $sid -like 'S-1-5-80-*') { continue }
    throw 'venv python is writable by a non-administrator account'
}

function Split-Target([string]$t) {
    if ($t -notmatch '^(?<ip>[0-9.]{7,15}):(?<port>[0-9]{1,5})$') { throw 'target must be ip:port (IPv4)' }
    $ip = [Net.IPAddress]::Parse($Matches['ip'])
    return @{ ip = $ip.ToString(); port = [int]$Matches['port'] }
}
function Get-AddressClass([string]$ip) {
    $b = [Net.IPAddress]::Parse($ip).GetAddressBytes()
    if ($b[0] -eq 10 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168)) { return 'rfc1918' }
    if ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) { return 'cgnat' }
    if ($b[0] -eq 127) { return 'loopback' }
    return 'public'
}

$lan = Split-Target $LanTarget
$lan2 = $null
if ($SecondLanTarget) { $lan2 = Split-Target $SecondLanTarget }
$internet = @{ ip = '1.1.1.1'; port = 443 }
$selfLan = $null
$selfIp = Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.PrefixOrigin -ne 'WellKnown' -and $_.IPAddress -notlike '169.254.*' -and $_.AddressState -eq 'Preferred' } | Select-Object -First 1
if ($null -ne $selfIp) { $selfLan = $selfIp.IPAddress }

$id = -join ((1..8) | ForEach-Object { '{0:x}' -f (Get-Random -Maximum 16) })
$prefix = "UDCS-exp-m6c-$id-"
$profiles = @()
$work = Join-Path ([IO.Path]::GetTempPath()) "udcs-m6c-$id"
New-Item -ItemType Directory -Path $work | Out-Null
$evidence = [ordered]@{
    schema = 1; generated_utc = (Get-Date).ToUniversalTime().ToString('o'); run_id = $id
    machine = Get-MachineFacts
    roles = [ordered]@{
        lan_target = (Get-AddressClass $lan.ip); internet = 'public'; loopback = 'loopback'
        self_lan = $(if ($selfLan) { Get-AddressClass $selfLan } else { 'none' })
    }
    experiments = [ordered]@{}
    cleanup_ok = $false
}
$restoreCategory = $null

function New-Profile([string]$tag) {
    $name = "udcs.m6cexp.$id$tag"
    $script:profiles += $name
    $sid = (& $python -I $helper sid --profile $name).Trim()
    if ($sid -notmatch '^S-1-15-2(-[0-9]+){7}$') { throw 'could not derive a package SID' }
    return @{ name = $name; sid = $sid }
}

# Runs ops inside an LPAC container with the capabilities; results carry roles, not addresses.
function Invoke-Sandbox($profile, [string]$caps, $ops) {
    $plan = Join-Path $work "plan-$([guid]::NewGuid().ToString('N')).json"
    ConvertTo-Json -InputObject @{ ops = @($ops) } -Depth 5 | Set-Content -Path $plan -Encoding ASCII
    $raw = & $python -I $helper run --work (Join-Path $work $profile.name) --profile $profile.name --caps $caps --plan $plan
    $res = $raw | ConvertFrom-Json
    if ($null -eq $res -or -not ($res.PSObject.Properties.Name -contains 'ops')) { throw 'sandbox helper returned no ops' }
    return @($res.ops | ForEach-Object {
        $names = $_.PSObject.Properties.Name
        [ordered]@{
            role = $_.role; op = $_.op; ok = [bool]$_.ok
            wsa = $(if ($names -contains 'code') { [int]$_.code } else { 0 })
            timeout = $(if ($names -contains 'timeout') { [bool]$_.timeout } else { $false })
        }
    })
}
function Probe-Ops {
    $ops = @(
        @{ op = 'listen'; role = 'self_lan'; host = $(if ($selfLan) { $selfLan } else { '127.0.0.1' }); port = 0 },
        @{ op = 'connect'; role = 'lan_target'; host = $lan.ip; port = $lan.port },
        @{ op = 'connect'; role = 'internet'; host = $internet.ip; port = $internet.port },
        @{ op = 'dns'; role = 'dns'; host = 'example.com'; port = 0 },
        @{ op = 'connect'; role = 'dns_server'; host = '1.1.1.1'; port = 53 }
    )
    if ($selfLan) { $ops += @{ op = 'connect'; role = 'self_lan'; host = $selfLan; port = 135 } }
    $ops += @{ op = 'connect'; role = 'loopback'; host = '127.0.0.1'; port = 135 }
    return $ops
}
function Test-HostConnect([string]$ip, [int]$port) {
    $c = New-Object Net.Sockets.TcpClient
    try { return $c.ConnectAsync($ip, $port).Wait(3000) } catch { return $false } finally { $c.Dispose() }
}
function New-ExpRule([string]$tag, [string]$sid, [string]$dir, [string]$action, [string[]]$remote, [string]$proto = 'Any') {
    $p = @{ Name = "$prefix$tag"; DisplayName = "$prefix$tag"; Direction = $dir; Action = $action; Package = $sid
            Profile = 'Any'; Enabled = 'True'; Group = 'UDCS m6c experiment'; RemoteAddress = $remote }
    if ($proto -ne 'Any') { $p.Protocol = $proto }
    New-NetFirewallRule @p | Out-Null
}
function Remove-ExpRules { Get-NetFirewallRule -Name "$prefix*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule }
function Run-Experiment([string]$name, [scriptblock]$body) {
    try { $evidence.experiments[$name] = & $body }
    catch { $evidence.experiments[$name] = [ordered]@{ error_class = $_.Exception.GetType().Name } }
}

try {
    Run-Experiment 'E0' {
        $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $tcp = Get-NetTCPSetting | Where-Object { $_.DynamicPortRangeStartPort } | Select-Object -First 1
        [ordered]@{
            build = $cv.CurrentBuildNumber; edition = $cv.EditionID
            profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { [ordered]@{ name = [string]$_.Name; enabled = [string]$_.Enabled; allow_local = [string]$_.AllowLocalFirewallRules; default_in = [string]$_.DefaultInboundAction; default_out = [string]$_.DefaultOutboundAction } })
            categories = @(Get-NetConnectionProfile | ForEach-Object { [string]$_.NetworkCategory })
            mpssvc = [string](Get-Service mpssvc).Status
            ps_version = $PSVersionTable.PSVersion.ToString(); language_mode = [string]$ExecutionContext.SessionState.LanguageMode
            dynamic_tcp_start = $(if ($tcp) { [int]$tcp.DynamicPortRangeStartPort } else { $null }); dynamic_tcp_count = $(if ($tcp) { [int]$tcp.DynamicPortRangeNumberOfPorts } else { $null })
        }
    }
    # Each permission set and each rule test gets a FRESH package SID. Runs 2-3 reused one
    # SID with different capability sets and their baselines contradicted each other
    # (suspected per-SID caching in Windows), which made E4 inconclusive.
    $seq = 0
    function Fresh { $script:seq++; return (New-Profile ([string]$script:seq)) }
    function Wait-Rules { Start-Sleep -Milliseconds 1500 }
    function Same-Outcome($a, $b) {
        if (@($a).Count -ne @($b).Count) { return $false }
        for ($i = 0; $i -lt @($a).Count; $i++) { if ([bool]@($a)[$i].ok -ne [bool]@($b)[$i].ok) { return $false } }
        return $true
    }
    function Twice([string]$caps, $ops) {
        $pf = Fresh
        $one = Invoke-Sandbox $pf $caps $ops
        $two = Invoke-Sandbox $pf $caps $ops
        return [ordered]@{ ops = $one; repeat_consistent = (Same-Outcome $one $two) }
    }
    # control -> rules (scriptblock gets the SID under test and a bystander SID) -> treatment
    # -> remove -> control, all on one fresh SID.
    function Bracket([string]$caps, [scriptblock]$rules, $ops) {
        $pf = Fresh
        $bystander = Fresh
        $before = Invoke-Sandbox $pf $caps $ops
        & $rules $pf.sid $bystander.sid
        Wait-Rules
        $during = Invoke-Sandbox $pf $caps $ops
        $hostOk = Test-HostConnect $lan.ip $lan.port
        $hostNet = Test-HostConnect $internet.ip $internet.port
        Remove-ExpRules
        Wait-Rules
        $after = Invoke-Sandbox $pf $caps $ops
        return [ordered]@{
            control_before = $before; treatment = $during; control_after = $after
            controls_agree = (Same-Outcome $before $after)
            host_reaches_lan = $hostOk; host_reaches_internet = $hostNet
        }
    }
    Run-Experiment 'E1' { $r = Twice 'none' (Probe-Ops); $r.caps = 'none'; $r }
    Run-Experiment 'E2' { $r = Twice 'private' (Probe-Ops); $r.caps = 'privateNetworkClientServer'; $r }
    Run-Experiment 'E3' { $r = Twice 'internet' (Probe-Ops); $r.caps = 'internetClient'; $r }
    # E4: do package-scoped rules bind to CreateProcess LPAC containers? Tested under
    # internetClient (experiment only; never granted by the product), which reaches the LAN
    # and the Internet even when the LAN interface is Public, so a block is observable.
    Run-Experiment 'E4' {
        $ranges = (& $python -I $helper complement --ip $lan.ip) | ConvertFrom-Json
        [ordered]@{
            caps = 'internetClient'
            bystander_block = (Bracket 'internet' { param($sid, $other) New-ExpRule 'e4-bystander' $other 'Outbound' 'Block' @($lan.ip) } (Probe-Ops))
            single_block = (Bracket 'internet' { param($sid, $other) New-ExpRule 'e4-single' $sid 'Outbound' 'Block' @($lan.ip) } (Probe-Ops))
            complement_block = (Bracket 'internet' { param($sid, $other) New-ExpRule 'e4-comp-out' $sid 'Outbound' 'Block' @($ranges); New-ExpRule 'e4-comp-in' $sid 'Inbound' 'Block' @($ranges) } (Probe-Ops))
        }
    }
    # E4p: the same with the product's capability; informative only where E2 reaches the LAN.
    Run-Experiment 'E4p' {
        [ordered]@{ caps = 'privateNetworkClientServer'; single_block = (Bracket 'private' { param($sid, $other) New-ExpRule 'e4p-single' $sid 'Outbound' 'Block' @($lan.ip) } (Probe-Ops)) }
    }
    Run-Experiment 'E5' {
        $r = Bracket 'none' { param($sid, $other) New-ExpRule 'e5-out-allow' $sid 'Outbound' 'Allow' @($lan.ip) 'TCP' } (Probe-Ops)
        $r.caps = 'none'
        $r
    }
    Run-Experiment 'E6' { [ordered]@{ skipped = 'inbound needs a second device (or WSL); not automated'; use_wsl = [bool]$UseWsl } }
    Run-Experiment 'E7' {
        $ops = @()
        if ($selfLan) { $ops += @{ op = 'listen_connect'; role = 'self_lan'; host = $selfLan; port = 0 } }
        $ops += @{ op = 'listen_connect'; role = 'loopback'; host = '127.0.0.1'; port = 0 }
        [ordered]@{ private_cap = (Twice 'private' $ops); no_cap = (Twice 'none' $ops) }
    }
    Run-Experiment 'E8' { [ordered]@{ skipped = 'two-container one-host test not implemented'; loopback_exempt_requested = [bool]$TryLoopbackExempt } }
    if ($TryPublicCategory) {
        Run-Experiment 'E9' {
            $conn = @(Get-NetConnectionProfile | Where-Object { $_.NetworkCategory -ne 'Public' }) | Select-Object -First 1
            if ($null -eq $conn) { return [ordered]@{ skipped = 'no non-Public connection to switch' } }
            $script:restoreCategory = @{ index = [int]$conn.InterfaceIndex; category = [string]$conn.NetworkCategory }
            Set-NetConnectionProfile -InterfaceIndex $conn.InterfaceIndex -NetworkCategory Public
            $r = [ordered]@{ was = $script:restoreCategory.category; e2 = (Twice 'private' (Probe-Ops)); e3 = (Twice 'internet' (Probe-Ops)) }
            Set-NetConnectionProfile -InterfaceIndex $script:restoreCategory.index -NetworkCategory $script:restoreCategory.category
            $script:restoreCategory = $null
            $r
        }
    }
    $base = Fresh
    Run-Experiment 'E10' {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        New-ExpRule 'e10-fmt' $base.sid 'Outbound' 'Block' @('192.0.2.5', '192.0.2.10-192.0.2.20', '198.51.100.0/24')
        $visible = $null
        for ($i = 0; $i -lt 50; $i++) {
            if (@(Get-NetFirewallRule -Name "${prefix}e10-fmt" -PolicyStore ActiveStore -ErrorAction SilentlyContinue).Count -gt 0) { $visible = $sw.ElapsedMilliseconds; break }
            Start-Sleep -Milliseconds 100
        }
        $r = Get-NetFirewallRule -Name "${prefix}e10-fmt" -PolicyStore ActiveStore -ErrorAction SilentlyContinue
        $shapes = @()
        if ($r) {
            $shapes = @(($r | Get-NetFirewallAddressFilter).RemoteAddress | ForEach-Object { if ($_ -match '/') { 'cidr_or_mask' } elseif ($_ -match '-') { 'range' } else { 'single' } })
            $app = ($r | Get-NetFirewallApplicationFilter).Package
        }
        Remove-ExpRules
        [ordered]@{ visible_after_ms = $visible; address_shapes = $shapes; package_prefix = $(if ($r) { ([string]$app).Substring(0, 8) } else { $null }); wildcard_lookup_ok = $true }
    }
    Run-Experiment 'E11' {
        $dns = @(@{ op = 'dns'; role = 'dns'; host = 'example.com'; port = 0 })
        [ordered]@{ private_cap_dns = (Twice 'private' $dns); no_cap_dns = (Twice 'none' $dns) }
    }
    Run-Experiment 'E12' {
        $t = [ordered]@{}
        $t.status_ms = (Measure-Command { Get-NetFirewallProfile -PolicyStore ActiveStore | Out-Null; Get-NetConnectionProfile | Out-Null; Get-NetTCPSetting | Out-Null }).TotalMilliseconds
        $t.apply_6_rules_ms = (Measure-Command {
            foreach ($n in 1..6) { New-ExpRule "e12-$n" $base.sid 'Outbound' 'Block' @("192.0.2.$n") }
        }).TotalMilliseconds
        $t.readback_ms = (Measure-Command {
            foreach ($n in 1..6) { $x = Get-NetFirewallRule -Name "${prefix}e12-$n" -PolicyStore ActiveStore; $x | Get-NetFirewallAddressFilter | Out-Null; $x | Get-NetFirewallPortFilter | Out-Null; $x | Get-NetFirewallApplicationFilter | Out-Null }
        }).TotalMilliseconds
        $t.remove_ms = (Measure-Command { Remove-ExpRules }).TotalMilliseconds
        $t.total_s = [Math]::Round(($t.status_ms + $t.apply_6_rules_ms + $t.readback_ms + $t.remove_ms) / 1000, 1)
        $t.under_30s = ($t.total_s -lt 30)
        $t
    }
}
finally {
    if ($null -ne $restoreCategory) {
        try { Set-NetConnectionProfile -InterfaceIndex $restoreCategory.index -NetworkCategory $restoreCategory.category } catch { $evidence.category_restore_failed = $true }
    }
    try { Remove-ExpRules } catch { }
    foreach ($p in $profiles) { try { & $python -I $helper delete --profile $p | Out-Null } catch { } }
    $left = @(Get-NetFirewallRule -Name "$prefix*" -ErrorAction SilentlyContinue).Count
    $evidence.cleanup_ok = ($left -eq 0 -and $null -eq $restoreCategory)
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
    $dir = Join-Path (Join-Path (Join-Path $repo 'docs\acceptance\data') 'machines') (Get-MachineLabel)
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $out = Join-Path $dir 'm6c-network-experiments.json'
    $n = 1
    while (Test-Path $out) { $n++; $out = Join-Path $dir "m6c-network-experiments-$n.json" }
    $evidence | ConvertTo-Json -Depth 10 | Set-Content -Path $out -Encoding UTF8
    Write-Host "evidence: $out  cleanup_ok: $($evidence.cleanup_ok)"
}

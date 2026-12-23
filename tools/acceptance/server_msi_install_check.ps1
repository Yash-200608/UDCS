<#
.SYNOPSIS
  Founder-run check of the UDCS Server MSI on this PC. Run elevated, only with the
  founder's approval: it installs services, opens firewall ports and adds a CA to this
  PC's Trusted Root store (all removed again at the end).

    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\acceptance\server_msi_install_check.ps1 -Msi .\dist\udcs-server-0.1.0-x64.msi

  Steps: install (silent, default ports, this PC's FQDN) -> three services running ->
  portal answers on 443 -> first admin created through the real /setup page with the code
  from setup-code.txt -> code files gone -> admin signs in to the console -> uninstall
  keeping data -> reinstall (data, admin and certificate kept, no new setup code) ->
  uninstall with REMOVEDATA=1 (services, rules, CA, data gone).
  Not covered here: a lab agent enrolling (needs a second PC or the agent MSI), and a
  version-to-version upgrade (needs two builds).

  Evidence: docs/acceptance/data/machines/<label>/server-msi-install-check[-n].json
  (no host names, no secrets). msiexec logs: %TEMP%\udcs-server-msi-*.log (not committed).
  The test admin's password is random, used once and never written anywhere.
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
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Services = @('UDCSController', 'UDCSPortal', 'UDCSConsole')
$Data = Join-Path $env:ProgramData 'UDCS\Server'
$Fqdn = ([Net.Dns]::GetHostEntry('localhost').HostName)
if ($Fqdn -eq 'localhost' -or -not $Fqdn) { $Fqdn = [Net.Dns]::GetHostName() }
$Fqdn = $Fqdn.ToLower()
$UpgradeCode = '{D2CCEBB1-7E0A-4825-AFED-72DA18A20E81}'

function Get-State {
    $svc = @{}
    foreach ($n in $Services) {
        $s = Get-CimInstance Win32_Service -Filter "Name='$n'" -ErrorAction SilentlyContinue
        $svc[$n] = $(if ($s) { [ordered]@{ state = [string]$s.State; account = [string]$s.StartName; start = [string]$s.StartMode } } else { $null })
    }
    $thumbFile = Join-Path $Data 'config\installed-ca.thumbprint'
    $thumb = $(if (Test-Path $thumbFile) { (Get-Content $thumbFile -Raw).Trim() } else { $null })
    $installer = New-Object -ComObject WindowsInstaller.Installer
    [ordered]@{
        services = $svc
        firewall_rules = @(Get-NetFirewallRule -DisplayName 'UDCS *' -ErrorAction SilentlyContinue | ForEach-Object { $_.DisplayName }) | Sort-Object
        data_present = Test-Path (Join-Path $Data 'data\udcs.db')
        setup_code_present = Test-Path (Join-Path $Data 'setup-code.txt')
        setup_hash_present = Test-Path (Join-Path $Data 'config\setup-code.sha256')
        ca_thumbprint_recorded = [bool]$thumb
        ca_in_root = $(if ($thumb) { [bool](Get-ChildItem Cert:\LocalMachine\Root | Where-Object Thumbprint -eq $thumb) } else { $false })
        product_registered = @($installer.RelatedProducts($UpgradeCode)).Count -gt 0
    }
}
function Invoke-Msiexec([string[]]$arguments, [string]$tag) {
    $log = Join-Path $env:TEMP "udcs-server-msi-$tag.log"
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $p = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList (@($arguments) + @('/qn', '/norestart', '/l*v', "`"$log`"")) -Wait -PassThru
    return [ordered]@{ exit_code = $p.ExitCode; seconds = [Math]::Round($sw.Elapsed.TotalSeconds, 1) }
}
function Wait-Running([int]$seconds = 120) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        # A service that isn't registered yet is $null; StrictMode forbids $null.Status.
        $up = @($Services | Where-Object { $s = Get-Service $_ -ErrorAction SilentlyContinue; $s -and $s.Status -eq 'Running' })
        if ($up.Count -eq $Services.Count) { return $true }
        Start-Sleep -Seconds 2
    }
    return $false
}
function Get-Status([string]$url) {
    for ($i = 0; $i -lt 30; $i++) {
        try {
            $r = Invoke-WebRequest -Uri $url -UseBasicParsing -MaximumRedirection 0 -ErrorAction Stop
            return [int]$r.StatusCode
        } catch {
            $resp = $_.Exception.Response
            if ($resp) { return [int]$resp.StatusCode }
            Start-Sleep -Seconds 2   # not listening yet
        }
    }
    return $null
}
function New-Password { -join ((1..24) | ForEach-Object { [char](Get-Random -InputObject (48..57 + 65..90 + 97..122)) }) }
function Get-Csrf([string]$html) { if ($html -match 'name="csrf" value="([^"]+)"') { return $Matches[1] }; throw 'no csrf field' }

$evidence = [ordered]@{
    schema = 1; kind = 'server-msi-install-check'
    generated_utc = (Get-Date).ToUniversalTime().ToString('o')
    machine = Get-MachineFacts
    msi = [ordered]@{ name = Split-Path $Msi -Leaf; sha256 = (Get-FileHash -Algorithm SHA256 $Msi).Hash.ToLower(); bytes = (Get-Item $Msi).Length }
    steps = [ordered]@{}; checks = [ordered]@{}
}
$c = $evidence.checks
$evidence.steps.before = Get-State
$c.clean_before = (-not $evidence.steps.before.product_registered)

# 1. install
$install = Invoke-Msiexec @('/i', "`"$Msi`"") 'install'
$install.running = Wait-Running
$install.state = Get-State
$evidence.steps.install = $install
$c.install_exit_ok = $install.exit_code -in 0, 3010
$c.install_services_running = $install.running
$c.install_virtual_accounts = @($Services | Where-Object { $install.state.services[$_] -and $install.state.services[$_].account -eq "NT SERVICE\$_" }).Count -eq 3
$c.install_firewall_rules = @($install.state.firewall_rules).Count -eq 3
$c.install_ca_in_root = $install.state.ca_in_root
$c.install_setup_code_written = $install.state.setup_code_present -and $install.state.setup_hash_present

# 2. portal and setup
$portal = Get-Status "https://$Fqdn/"
$c.portal_answers = $portal -in 200, 303
$web = New-Object Microsoft.PowerShell.Commands.WebRequestSession
$code = (Get-Content (Join-Path $Data 'setup-code.txt') -Raw).Trim()
$admin = 'acceptance-admin'
$password = New-Password
$page = Invoke-WebRequest -Uri 'https://localhost:8444/setup' -UseBasicParsing -WebSession $web
$form = @{ csrf = (Get-Csrf $page.Content); code = $code; username = $admin; display_name = 'Acceptance admin'; password = $password; password2 = $password }
try {
    $r = Invoke-WebRequest -Uri 'https://localhost:8444/setup' -Method Post -Body $form -UseBasicParsing -WebSession $web -MaximumRedirection 0 -Headers @{ Origin = 'https://localhost:8444'; 'Sec-Fetch-Site' = 'same-origin' }
    $setupStatus = [int]$r.StatusCode
} catch { $setupStatus = [int]$_.Exception.Response.StatusCode }
$code = $null
$afterSetup = Get-State
$c.setup_created_admin = $setupStatus -eq 303
$c.setup_files_removed = (-not $afterSetup.setup_code_present) -and (-not $afterSetup.setup_hash_present)
$c.setup_closed_after = (Get-Status 'https://localhost:8444/setup') -eq 404

# 3. admin signs in to the console (its public name)
$web2 = New-Object Microsoft.PowerShell.Commands.WebRequestSession
$signin = Invoke-WebRequest -Uri "https://${Fqdn}:8444/signin" -UseBasicParsing -WebSession $web2
try {
    $r = Invoke-WebRequest -Uri "https://${Fqdn}:8444/signin" -Method Post -UseBasicParsing -WebSession $web2 -MaximumRedirection 0 -Body @{ csrf = (Get-Csrf $signin.Content); username = $admin; password = $password } -Headers @{ Origin = "https://${Fqdn}:8444"; 'Sec-Fetch-Site' = 'same-origin' }
    $signinStatus = [int]$r.StatusCode
} catch { $signinStatus = [int]$_.Exception.Response.StatusCode }
$c.console_signin = $signinStatus -eq 303

# 4. uninstall keeping data, 5. reinstall
$evidence.steps.uninstall = Invoke-Msiexec @('/x', "`"$Msi`"") 'uninstall'
$evidence.steps.uninstall.state = Get-State
$u = $evidence.steps.uninstall.state
$c.uninstall_exit_ok = $evidence.steps.uninstall.exit_code -in 0, 3010
$c.uninstall_removed_services_rules_ca = (@($Services | Where-Object { $u.services[$_] }).Count -eq 0) -and (@($u.firewall_rules).Count -eq 0) -and (-not $u.ca_in_root) -and (-not $u.product_registered)
$c.uninstall_kept_data = $u.data_present

$re = Invoke-Msiexec @('/i', "`"$Msi`"") 'reinstall'
$re.running = Wait-Running
$re.state = Get-State
$evidence.steps.reinstall = $re
$c.reinstall_running_and_trusted = $re.running -and $re.state.ca_in_root
$c.reinstall_no_new_setup_code = (-not $re.state.setup_code_present)
$web3 = New-Object Microsoft.PowerShell.Commands.WebRequestSession
$signin = Invoke-WebRequest -Uri "https://${Fqdn}:8444/signin" -UseBasicParsing -WebSession $web3
try {
    $r = Invoke-WebRequest -Uri "https://${Fqdn}:8444/signin" -Method Post -UseBasicParsing -WebSession $web3 -MaximumRedirection 0 -Body @{ csrf = (Get-Csrf $signin.Content); username = $admin; password = $password } -Headers @{ Origin = "https://${Fqdn}:8444"; 'Sec-Fetch-Site' = 'same-origin' }
    $s2 = [int]$r.StatusCode
} catch { $s2 = [int]$_.Exception.Response.StatusCode }
$c.reinstall_admin_kept = $s2 -eq 303
$password = $null

# 6. uninstall removing data
$evidence.steps.remove_all = Invoke-Msiexec @('/x', "`"$Msi`"", 'REMOVEDATA=1') 'remove-all'
$evidence.steps.remove_all.state = Get-State
$f = $evidence.steps.remove_all.state
$c.remove_all_clean = (-not $f.product_registered) -and (-not (Test-Path $Data)) -and (@($f.firewall_rules).Count -eq 0)

$evidence.verdict = $(if (@($c.Values | Where-Object { -not $_ }).Count -eq 0) { 'PASS' } else { 'FAIL' })
$repo = Split-Path (Split-Path $PSScriptRoot)
$dir = Split-Path (Get-MachineEvidencePath (Join-Path $repo 'docs\acceptance\data'))
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$n = 1
do { $suffix = $(if ($n -eq 1) { '' } else { "-$n" }); $out = Join-Path $dir "server-msi-install-check$suffix.json"; $n++ } while (Test-Path -LiteralPath $out)
$evidence | ConvertTo-Json -Depth 8 | Set-Content -Path $out -Encoding UTF8
foreach ($k in $c.Keys) { '{0} {1}' -f $(if ($c[$k]) { '[ OK ]' } else { '[FAIL]' }), $k }
"verdict: $($evidence.verdict)"
"evidence: $out"
"msiexec logs: $env:TEMP\udcs-server-msi-*.log"

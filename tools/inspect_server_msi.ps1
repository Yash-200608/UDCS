<#
.SYNOPSIS
  Read-only inspection of a built UDCS Server MSI. Opens the database read-only and
  changes nothing on this machine.

  powershell -NoProfile -File tools\inspect_server_msi.ps1 dist\udcs-server-0.1.0-x64.msi

  Checks:
  - the sequence and the custom actions;
  - that DATABASE_URL is a hidden property;
  - that every custom-action command, formatted the way Windows Installer formats it,
    actually starts. Python commands run against the staged payload (build\server-msi\
    payload) with stubs that only parse the arguments; the -EncodedCommand script is
    decoded and parsed. Nothing is configured or removed.
#>
param([Parameter(Mandatory)][string]$Msi)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$repo = Split-Path $PSScriptRoot
$payload = Join-Path $repo 'build\server-msi\payload'
if (-not (Test-Path (Join-Path $payload 'python\python.exe'))) {
    throw "no staged payload at $payload; run tools/build_server_msi.py first"
}
$installer = New-Object -ComObject WindowsInstaller.Installer
$db = $installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $installer, @((Resolve-Path $Msi).Path, 0))
function Query([string]$sql, [int]$cols) {
    $view = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @($sql))
    $view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null) | Out-Null
    $rows = @()
    while ($true) {
        $rec = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
        if ($null -eq $rec) { break }
        $row = @()
        for ($i = 1; $i -le $cols; $i++) { $row += [string]$rec.StringData($i) }
        $rows += , $row
    }
    $view.GetType().InvokeMember('Close', 'InvokeMethod', $null, $view, $null) | Out-Null
    foreach ($r in $rows) { , $r }
}
'== execute sequence'
@(Query "SELECT Action, Condition, Sequence FROM InstallExecuteSequence ORDER BY Sequence" 3) |
    Where-Object { $_[0] -match 'Server|Files|InstallInitialize|InstallFinalize|RemoveExistingProducts' } |
    ForEach-Object { '{0,5}  {1,-24} {2}' -f $_[2], $_[0], $_[1] }
'== properties'
$props = @{}
foreach ($r in @(Query "SELECT Property, Value FROM Property" 2)) { $props[$r[0]] = $r[1] }
foreach ($k in 'UpgradeCode', 'ProductVersion', 'MsiHiddenProperties', 'SecureCustomProperties', 'CONSOLE_SCOPE', 'PORTAL_PORT', 'CONTROLLER_PORT', 'CONSOLE_PORT') {
    '{0} = {1}' -f $k, $(if ($props.ContainsKey($k)) { $props[$k] } else { '(unset)' })
}
$bad = 0
if (-not ($props.ContainsKey('MsiHiddenProperties') -and $props['MsiHiddenProperties'] -match 'DATABASE_URL')) {
    'BAD: DATABASE_URL is not in MsiHiddenProperties'; $bad++
}
if ($props['UpgradeCode'] -eq '{5B8BB01A-7170-4321-AE56-7C71185048A1}') { 'BAD: this is the agent''s UpgradeCode'; $bad++ }

'== custom action commands (formatted as Windows Installer does, then started)'
$stubDir = Join-Path $env:TEMP ('udcs-server-msi-inspect-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stubDir | Out-Null
$prelude = "import os, site, sys`nsite.addsitedir(r'$payload\site')`n"
Set-Content -Encoding ASCII -Path (Join-Path $stubDir 'run_configure.py') -Value ($prelude + "from udcs_server.configure import parse`no = parse(sys.argv[1:])`nassert o.portal_port and o.console_scope in ('localsubnet', 'any'), o`n")
Set-Content -Encoding ASCII -Path (Join-Path $stubDir 'run_remove.py') -Value ($prelude + "import argparse`np = argparse.ArgumentParser(); p.add_argument('--remove-data', action='store_true'); p.parse_args()`n")
function Invoke-Exact([string]$CommandLine) {
    if ($CommandLine -notmatch '^"([^"]+)"\s+(.*)$') { return 'no quoted program' }
    $psi = New-Object Diagnostics.ProcessStartInfo $Matches[1]
    $psi.Arguments = $Matches[2]; $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $p = [Diagnostics.Process]::Start($psi)
    $out = $p.StandardOutput.ReadToEnd() + $p.StandardError.ReadToEnd(); $p.WaitForExit()
    if ($p.ExitCode -ne 0) { return "exit $($p.ExitCode): " + ((@($out -split "`n") | Where-Object { $_ -match '\S' } | Select-Object -Last 1)) }
    return $null
}
$samples = @(
    @{ '[SERVER_NAME]' = ''; '[DATABASE_URL]' = ''; '[CERT_FILE]' = ''; '[KEY_FILE]' = ''; '[CONSOLE_SCOPE]' = 'localsubnet'; '[PORTAL_PORT]' = '443'; '[CONTROLLER_PORT]' = '8443'; '[CONSOLE_PORT]' = '8444' },
    @{ '[SERVER_NAME]' = 'udcs.campus.edu'; '[DATABASE_URL]' = 'postgresql+psycopg://u:p@db/udcs'; '[CERT_FILE]' = 'C:\cert dir\s.pem'; '[KEY_FILE]' = 'C:\cert dir\s.key'; '[CONSOLE_SCOPE]' = 'any'; '[PORTAL_PORT]' = '8080'; '[CONTROLLER_PORT]' = '9443'; '[CONSOLE_PORT]' = '9444' }
)
foreach ($row in @(Query "SELECT Action, Target FROM CustomAction WHERE Type = 51" 2)) {
    if ($row[0] -notmatch 'Server') { continue }
    $problems = @()
    foreach ($sample in $samples) {
        $text = $row[1].Replace('[System64Folder]', "$env:SystemRoot\System32\").Replace('[INSTALLFOLDER]', "$payload\")
        foreach ($k in $sample.Keys) { $text = $text.Replace($k, $sample[$k]) }
        if ($text -match '\[|\]') { $problems += 'an unexpanded [..] remains'; continue }
        if ($text -match '-Command\s') { $problems += 'inline -Command is not allowed'; continue }
        if ($text -match '-EncodedCommand\s+(\S+)') {
            $script = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($Matches[1]))
            $e = $null; [void][Management.Automation.Language.Parser]::ParseInput($script, [ref]$null, [ref]$e)
            if ($e.Count) { $problems += "encoded script: $($e.Count) parse error(s)" }
            continue
        }
        $text = $text.Replace("$payload\run_configure.py", "$stubDir\run_configure.py").Replace("$payload\run_remove.py", "$stubDir\run_remove.py")
        $r = Invoke-Exact $text
        if ($r) { $problems += $r }
    }
    if ($problems) { $bad++ }
    '{0,-18} {1}' -f $row[0], $(if ($problems) { 'BAD: ' + ((@($problems) | Select-Object -Unique) -join '; ') } else { 'ok (started with empty and real values)' })
}
Remove-Item -Recurse -Force $stubDir
'== dialogs'
(@(Query "SELECT Dialog FROM Dialog" 1) | ForEach-Object { $_[0] }) -join ', '
'== files'
@(Query "SELECT File FROM File" 1).Count
if ($bad) { Write-Error "$bad problem(s) found" }

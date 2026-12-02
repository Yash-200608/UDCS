<#
.SYNOPSIS
  Read-only inspection of a built UDCS Agent MSI: sequence, custom actions, hidden
  properties, dialogs and file count. Opens the database read-only; changes nothing.
  powershell -NoProfile -File tools\inspect_msi.ps1 dist\udcs-agent-0.1.0-x64.msi
#>
param([Parameter(Mandatory)][string]$Msi)
$ErrorActionPreference = 'Stop'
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
    foreach ($r in $rows) { , $r }  # one array per row down the pipeline
}
'== execute sequence (custom actions and file steps)'
Query "SELECT Action, Condition, Sequence FROM InstallExecuteSequence ORDER BY Sequence" 3 |
    Where-Object { $_[0] -match 'Agent|Files|InstallInitialize|InstallFinalize|RemoveExistingProducts|Set' } |
    ForEach-Object { '{0,5}  {1,-24} {2}' -f $_[2], $_[0], $_[1] }
'== custom action types'
Query "SELECT Action, Type, Source FROM CustomAction" 3 | Where-Object { $_[0] -match 'Agent' } |
    ForEach-Object { '{0,-18} type={1} source={2}' -f $_[0], $_[1], $_[2] }
'== properties'
Query "SELECT Property, Value FROM Property" 2 | Where-Object { $_[0] -match 'MsiHiddenProperties|UpgradeCode|ProductVersion|ARPNOMODIFY|ALLUSERS|SecureCustomProperties' } |
    ForEach-Object { '{0} = {1}' -f $_[0], $_[1] }
'== custom action commands (MSI formatted strings, run as Windows Installer runs them)'
# Windows Installer formats these ([X] = property, {..} dropped when a reference is empty),
# then QuietExec starts them with CreateProcess, so powershell.exe parses the raw command
# line. Both layers broke real installs. Here each command is formatted with sample values
# and actually started: -EncodedCommand is decoded and parsed; -File runs a stub that has
# the real script's param block (nothing is installed); inline -Command is refused.
$repo = Split-Path $PSScriptRoot
$stubDir = Join-Path $env:TEMP ('udcs-msi-inspect-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stubDir | Out-Null
foreach ($name in 'install-agent.ps1', 'uninstall-agent.ps1') {
    $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $repo "infrastructure\windows\$name"), [ref]$null, [ref]$null)
    Set-Content -Path (Join-Path $stubDir $name) -Encoding ASCII -Value ("[CmdletBinding()]`n" + $ast.ParamBlock.Extent.Text + "`nexit 0")
}
function Invoke-Exact([string]$CommandLine) {
    if ($CommandLine -notmatch '^"([^"]+)"\s+(.*)$') { return 'no quoted program' }
    $psi = New-Object Diagnostics.ProcessStartInfo $Matches[1]
    $psi.Arguments = $Matches[2]; $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $p = [Diagnostics.Process]::Start($psi)
    $out = $p.StandardOutput.ReadToEnd() + $p.StandardError.ReadToEnd(); $p.WaitForExit()
    if ($p.ExitCode -ne 0) { return "exit $($p.ExitCode): " + (($out -split "`n") | Where-Object { $_ -match '\S' } | Select-Object -First 1) }
    return $null
}
$samples = @(
    @{ '[CONTROLLER_URL]' = ''; '[ENROLLMENT_KEY]' = ''; '[CA_BUNDLE]' = ''; '[NODE_NAME]' = '' },
    @{ '[CONTROLLER_URL]' = 'https://udcs.example.edu:8443'; '[ENROLLMENT_KEY]' = 'k-123'; '[CA_BUNDLE]' = 'C:\ca dir\ca.pem'; '[NODE_NAME]' = 'lab pc 7' }
)
$bad = 0
foreach ($row in @(Query "SELECT Action, Target FROM CustomAction WHERE Type = 51" 2)) {
    $problems = @()
    foreach ($sample in $samples) {
        $text = $row[1].Replace('[System64Folder]', "$env:SystemRoot\System32\").Replace('[INSTALLFOLDER]', "$stubDir\installer-root\")
        foreach ($k in $sample.Keys) { $text = $text.Replace($k, $sample[$k]) }
        if ($text -match '\[|\]') { $problems += 'an unexpanded [..] remains'; continue }
        if ($text -match '-Command\s') { $problems += 'inline -Command is not allowed (quote parsing)'; continue }
        if ($text -match '-EncodedCommand\s+(\S+)') {
            $script = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($Matches[1]))
            $e = $null; [void][Management.Automation.Language.Parser]::ParseInput($script, [ref]$null, [ref]$e)
            if ($e.Count) { $problems += "encoded script: $($e.Count) parse error(s)" }
            continue
        }
        $text = $text.Replace("$stubDir\installer-root\installer\", "$stubDir\")
        $r = Invoke-Exact $text
        if ($r) { $problems += $r }
    }
    if ($problems) { $bad++ }
    '{0,-18} {1}' -f $row[0], $(if ($problems) { 'BAD: ' + ($problems | Select-Object -Unique) -join '; ' } else { 'ok (started for real with empty and real values)' })
}
Remove-Item -Recurse -Force $stubDir
if ($bad) { Write-Error "$bad custom action command(s) would fail on a real install" }
'== dialogs'
(Query "SELECT Dialog FROM Dialog" 1 | ForEach-Object { $_[0] }) -join ', '
'== files'
@(Query "SELECT File FROM File" 1).Count

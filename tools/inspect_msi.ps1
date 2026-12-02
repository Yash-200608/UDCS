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
'== custom action commands (MSI formatted strings)'
# [X] is a property reference and {...} a block that vanishes if a reference in it is empty.
# Expand the known properties, then nothing bracketed may remain and the PowerShell part
# must parse: a stray [Type] literal is silently deleted by Windows Installer.
$known = @{ '[System64Folder]' = 'C:\Windows\System32\'; '[INSTALLFOLDER]' = 'C:\Program Files\UDCS\Agent\'
            '[CONTROLLER_URL]' = ''; '[ENROLLMENT_KEY]' = ''; '[CA_BUNDLE]' = ''; '[NODE_NAME]' = '' }
$bad = 0
foreach ($row in @(Query "SELECT Action, Target FROM CustomAction WHERE Type = 51" 2)) {
    $text = $row[1]
    foreach ($k in $known.Keys) { $text = $text.Replace($k, $known[$k]) }
    $stray = [regex]::Matches($text, '[\[\]{}]').Count
    $cmd = $null
    if ($text -match '-Command "(.*)"$') { $cmd = $Matches[1].Replace('""', '"') }
    $parseErrors = 0
    if ($cmd) { $e = $null; [void][Management.Automation.Language.Parser]::ParseInput($cmd, [ref]$null, [ref]$e); $parseErrors = $e.Count }
    $ok = ($stray -eq 0 -or $cmd) -and $parseErrors -eq 0 -and -not ($cmd -and $text -match '\[[A-Za-z]')
    if (-not $ok) { $bad++ }
    '{0,-18} {1} (unexpanded brackets/braces: {2}, PowerShell parse errors: {3})' -f $row[0], $(if ($ok) { 'ok' } else { 'BAD' }), $stray, $parseErrors
}
if ($bad) { Write-Error "$bad custom action command(s) would be mangled by Windows Installer" }
'== dialogs'
(Query "SELECT Dialog FROM Dialog" 1 | ForEach-Object { $_[0] }) -join ', '
'== files'
@(Query "SELECT File FROM File" 1).Count

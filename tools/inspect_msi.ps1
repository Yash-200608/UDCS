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
'== dialogs'
(Query "SELECT Dialog FROM Dialog" 1 | ForEach-Object { $_[0] }) -join ', '
'== files'
@(Query "SELECT File FROM File" 1).Count

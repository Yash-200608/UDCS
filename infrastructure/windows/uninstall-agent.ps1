<#
.SYNOPSIS
  Remove the UDCS Node Agent service. Run elevated.
  -RemoveData also deletes C:\ProgramData\UDCS\agent (node identity, checkpoints, logs);
  without it, a reinstall keeps the same node identity.
  -KeepFiles leaves the program folder in place (the MSI removes its own files).
#>
[CmdletBinding()]
param(
    [string]$InstallDir = "$env:ProgramFiles\UDCS\Agent",
    [string]$DataDir = "$env:ProgramData\UDCS\agent",
    [switch]$RemoveData,
    [switch]$KeepFiles
)
$ErrorActionPreference = 'Stop'
$ServiceName = 'UDCSAgent'
# The session helper runs from the program folder and holds its files open (I-5): stop it first.
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'UDCSSessionHelper' -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name = 'pythonw.exe'" |
    Where-Object { $_.CommandLine -like '*run_helper.py*' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -ne 'Stopped') {
        Stop-Service -Name $ServiceName -Force
        $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    }
    sc.exe delete $ServiceName | Out-Null
}
# M6c: firewall rules the agent created for gang ranks (strict name match; nothing else is touched).
$gangRuleName = '^UDCS-gang-[0-9a-f]{8}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[1-9][0-9]{0,9}-(in-block|out-block|out-ports|out-udp|out-icmp4|out-icmp6|in-ports|in-udp|in-allow|out-allow)\z'
foreach ($rule in @(Get-NetFirewallRule -Name 'UDCS-gang-*' -PolicyStore PersistentStore -ErrorAction SilentlyContinue)) {
    if ($rule.Name -cmatch $gangRuleName) {
        Remove-NetFirewallRule -Name $rule.Name -PolicyStore PersistentStore
    }
}
if (-not $KeepFiles -and (Test-Path $InstallDir)) { Remove-Item -Recurse -Force $InstallDir }
if ($RemoveData -and (Test-Path $DataDir)) { Remove-Item -Recurse -Force $DataDir }
Write-Host 'UDCS Node Agent removed.'

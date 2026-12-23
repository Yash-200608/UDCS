<#
.SYNOPSIS
  Install (or upgrade) the UDCS Node Agent as a Windows service. Run elevated.

.DESCRIPTION
  - Copies a staged agent (tools/package_agent.py) to "C:\Program Files\UDCS\Agent"
    (admin-writable only; the service never runs code from a user-writable folder).
  - Refuses a staging folder that any account other than SYSTEM, Administrators,
    TrustedInstaller, domain admins or the installing account can change, and an
    -InstallDir outside "C:\Program Files\UDCS".
  - Creates C:\ProgramData\UDCS\agent with an ACL of SYSTEM + Administrators only
    (node credential, policy, workload state, logs).
  - Optionally enrolls the machine. The LAB ENROLLMENT KEY is read from the environment
    variable UDCS_ENROLLMENT_TOKEN and is never written to disk; only the node's own
    credential (DPAPI-encrypted) is stored.
  - Registers the service: delayed auto-start, LocalSystem, restart on failure
    (5 s / 15 s / 60 s), failure flag on, reset after 1 day.
  - Registers the per-session helper (pythonw.exe: no window) under HKLM Run.

  -InPlace: the files are already in InstallDir (the MSI copies them); skip the copy.
  -EnrollmentKey: used only by the MSI's SYSTEM custom action; it is handed to the enroll
  step through the environment, never written to disk.

.EXAMPLE
  $env:UDCS_ENROLLMENT_TOKEN = "<lab key from IT>"
  .\install-agent.ps1 -Staging \\deploy\udcs-agent -ControllerUrl https://udcs.campus.edu:8443 -CaBundle \\deploy\campus-ca.pem
#>
[CmdletBinding()]
param(
    [string]$Staging,
    [string]$ControllerUrl,
    [string]$CaBundle,
    [string]$NodeName,
    [string]$InstallDir = "$env:ProgramFiles\UDCS\Agent",
    [string]$DataDir = "$env:ProgramData\UDCS\agent",
    [string]$EnrollmentKey,
    [switch]$InPlace,
    [switch]$NoStart
)
$ErrorActionPreference = 'Stop'
$ServiceName = 'UDCSAgent'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell (Run as administrator).'
}
$InstallDir = $InstallDir.TrimEnd('\')
if ($InPlace) {
    if (-not (Test-Path (Join-Path $InstallDir 'run_service.py'))) { throw "No agent installed at $InstallDir" }
} elseif (-not $Staging -or -not (Test-Path (Join-Path $Staging 'run_service.py'))) {
    throw "No staged agent at $Staging"
}
if ($EnrollmentKey) { $env:UDCS_ENROLLMENT_TOKEN = $EnrollmentKey }

# SYSTEM, Administrators, TrustedInstaller.
$TrustedOwners = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')

# The first account outside the trusted ones (those above, domain admins and whoever runs
# this installer) that owns $Path or is allowed any of the rights in $Mask on it.
function Get-UntrustedWriter([string]$Path, [int]$Mask) {
    $sidType = [Security.Principal.SecurityIdentifier]
    $trusted = $TrustedOwners + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $acl = Get-Acl -LiteralPath $Path
    $allowed = @($acl.GetAccessRules($true, $true, $sidType) | Where-Object {
        $_.AccessControlType -eq 'Allow' -and
        -not ($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
        ([int]$_.FileSystemRights -band $Mask)
    } | ForEach-Object { $_.IdentityReference.Value })
    # CREATOR OWNER and OWNER RIGHTS only ever mean the owner, which is checked itself.
    foreach ($sid in @($acl.GetOwner($sidType).Value) + $allowed) {
        if ($trusted -contains $sid -or $sid -match '^S-1-5-21-.+-512$') { continue }
        if ($sid -eq 'S-1-3-0' -or $sid -eq 'S-1-3-4') { continue }
        # AppContainer package and capability SIDs never widen access to another account:
        # Windows requires the user's own SIDs to be allowed as well.
        if ($sid -like 'S-1-15-*') { continue }
        return $sid
    }
}

# Everything under $Path becomes code that runs as SYSTEM, so no other account may be able
# to change it, or swap the folder from a parent, between the build and the copy.
function Assert-TrustedStaging([string]$Path) {
    # Delete, delete child, change permissions, take ownership, generic all.
    $replace = 0x10000 -bor 0x40 -bor 0x40000 -bor 0x80000 -bor 0x10000000
    # Also: create or write files, create folders, write attributes (enough to turn an empty
    # folder into a junction), generic write.
    $write = $replace -bor 0x2 -bor 0x4 -bor 0x10 -bor 0x100 -bor 0x40000000
    $root = Get-Item -LiteralPath $Path -Force
    $checks = @(@($root) + @(Get-ChildItem -LiteralPath $root.FullName -Recurse -Force) |
        ForEach-Object { @{ Item = $_; Mask = $write } })
    for ($dir = $root.Parent; $dir; $dir = $dir.Parent) {
        # A drive or share root cannot itself be deleted or renamed.
        $mask = if ($dir.Parent) { $replace } else { $replace -band (-bnot 0x10000) }
        $checks += @{ Item = $dir; Mask = $mask }
    }
    foreach ($check in $checks) {
        $path = $check.Item.FullName
        # A link's own permissions say nothing about its target, which robocopy would copy.
        if ($check.Item.LinkType -eq 'Junction' -or $check.Item.LinkType -eq 'SymbolicLink') {
            throw "Refusing to install: $path is a link. Stage the agent in real folders only."
        }
        $sid = Get-UntrustedWriter $path $check.Mask
        if ($sid) {
            throw ("Refusing to install: $sid can change $path, so it could replace code " +
                'that runs as SYSTEM. Stage the agent where only SYSTEM and Administrators can write.')
        }
    }
}

# robocopy /MIR deletes whatever is in the target but not in the staged build.
function Assert-InstallDir([string]$Path) {
    $base = [IO.Path]::GetFullPath((Join-Path $env:ProgramFiles 'UDCS')) + '\'
    $ok = [IO.Path]::IsPathRooted($Path)
    if ($ok) {
        $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
        $ok = $full.StartsWith($base, [StringComparison]::OrdinalIgnoreCase)
    }
    if (-not $ok) { throw "-InstallDir must be a folder inside $base (got $Path)" }
}

# With -InPlace the MSI has already put the files under Program Files; nothing is copied.
if (-not $InPlace) {
    Assert-InstallDir $InstallDir
    Assert-TrustedStaging $Staging
}

# 1. Stop an existing installation (upgrade path). Its workloads checkpoint continuously.
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing -and $existing.Status -ne 'Stopped') {
    Stop-Service -Name $ServiceName -Force
    (Get-Service $ServiceName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
}

# 2. Program files (admin-only by inheritance from Program Files).
if (-not $InPlace) {
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    robocopy $Staging $InstallDir /MIR /XJ /NFL /NDL /NJH /NJS /NP | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "robocopy failed ($LASTEXITCODE)" }
}

# 3. Data directory: SYSTEM + Administrators only.
#    Users may create folders under C:\ProgramData by default, so a student could have
#    pre-created (and still own) these folders, added their own ACEs, or planted junctions
#    that the SYSTEM service would write through. Anything not admin-owned, or containing
#    a reparse point, is moved aside; then a fresh owner + protected ACL is applied.
function Protect-AgentDirectory([string]$Path) {
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force
        $owner = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
        $isReparse = ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0
        # A link is never entered: listing or re-owning it would act on whatever it points at.
        $planted = if (-not $isReparse) {
            Get-ChildItem -LiteralPath $Path -Recurse -Force -Attributes ReparsePoint -ErrorAction SilentlyContinue
        }
        if ($isReparse -or ($TrustedOwners -notcontains $owner) -or $planted) {
            $aside = "$Path.untrusted-" + (Get-Date -Format 'yyyyMMddHHmmss')
            Write-Warning "$Path is not admin-controlled (owner $owner, reparse points: $($isReparse -or [bool]$planted)); moving it to $aside"
            if (-not $isReparse) { icacls $Path /setowner '*S-1-5-32-544' /C /Q | Out-Null }
            Rename-Item -LiteralPath $Path -NewName (Split-Path $aside -Leaf)
        }
    }
    New-Item -ItemType Directory -Force -Path $Path | Out-Null
    icacls $Path /setowner '*S-1-5-32-544' /T /C /Q | Out-Null
    icacls $Path /reset /T /C /Q | Out-Null  # drop every explicit ACE, including foreign ones
    icacls $Path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed on $Path" }
}
Protect-AgentDirectory (Split-Path $DataDir -Parent)
Protect-AgentDirectory $DataDir

$python = Join-Path $InstallDir 'python\python.exe'
$pythonw = Join-Path $InstallDir 'python\pythonw.exe'

# 4. Optional enrollment (lab key from the environment only).
$enrolled = Test-Path (Join-Path $DataDir 'node-credential.bin')
if ($ControllerUrl -and $enrolled) {
    Write-Host 'Already enrolled: keeping the existing node identity (revoke and remove data to re-enroll).'
} elseif ($ControllerUrl) {
    if (-not $env:UDCS_ENROLLMENT_TOKEN) { throw 'Set $env:UDCS_ENROLLMENT_TOKEN to the lab enrollment key.' }
    $enrollArgs = @('-I', (Join-Path $InstallDir 'run_agent.py'), '--data-dir', $DataDir, 'enroll',
                    '--controller-url', $ControllerUrl)
    if ($CaBundle) {
        Copy-Item $CaBundle (Join-Path $DataDir 'controller-ca.pem') -Force
        $enrollArgs += @('--ca-bundle', (Join-Path $DataDir 'controller-ca.pem'))
    }
    if ($NodeName) { $enrollArgs += @('--name', $NodeName) }
    & $python @enrollArgs
    if ($LASTEXITCODE -ne 0) { throw 'Enrollment failed (see message above).' }
}

# 5. Service registration.
$binPath = "`"$python`" -I `"$(Join-Path $InstallDir 'run_service.py')`""
if (-not $existing) {
    New-Service -Name $ServiceName -BinaryPathName $binPath -DisplayName 'UDCS Node Agent' `
        -StartupType Automatic -Description 'Lends spare CPU/GPU capacity to the university UDCS pool. The local user always has priority.' | Out-Null
} else {
    sc.exe config $ServiceName binPath= $binPath | Out-Null
}
sc.exe config $ServiceName start= delayed-auto | Out-Null
sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/15000/restart/60000 | Out-Null
sc.exe failureflag $ServiceName 1 | Out-Null
sc.exe sidtype $ServiceName unrestricted | Out-Null

# 6. Per-session helper at every logon (no window: pythonw).
$run = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
Set-ItemProperty -Path $run -Name 'UDCSSessionHelper' -Value "`"$pythonw`" -I `"$(Join-Path $InstallDir 'run_helper.py')`""

if (-not $NoStart) { Start-Service -Name $ServiceName }
Get-Service $ServiceName | Format-Table Name, Status, StartType -AutoSize
Write-Host "Installed. Logs: $DataDir\logs\agent.log   Status: $DataDir\status\governor.json"

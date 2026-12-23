# Deploying the UDCS Node Agent on Windows lab PCs

Audience: university IT. Students never interact with the agent.

## What gets installed

| Item | Location | Notes |
|---|---|---|
| Service `UDCSAgent` ("UDCS Node Agent") | — | LocalSystem, **Automatic (Delayed Start)**, restart on failure 5 s / 15 s / 60 s, failure counter reset after 1 day, failure flag on |
| Program files | `C:\Program Files\UDCS\Agent` | private CPython runtime + agent; admin-writable only |
| Data directory | `C:\ProgramData\UDCS\agent` | ACL: SYSTEM + Administrators only. Holds the node credential (DPAPI machine-scope), cached policy, workload state and checkpoints, logs (`logs\agent.log`, 5 MiB × 4), status (`status\governor.json`) |
| Session helper | `HKLM\...\Run\UDCSSessionHelper` | `pythonw.exe` (no window) started at each logon; reports only idle time and full-screen/presentation state, over a local named pipe |

The agent opens **no listening network ports**. It only connects out to the controller over HTTPS.

## Before deploying

1. **Controller:** reachable over HTTPS from the lab subnet, with a certificate from a CA the PCs trust. For a private CA, distribute `campus-ca.pem` with the package.
2. **Lab enrollment key:** an admin creates one per lab and deployment wave:

   ```powershell
   udcs-controller create-enrollment-key --created-by itadmin --lab "CS Lab B" --max-uses 60 --ttl-minutes 2880
   ```

   - The key can enroll **at most `--max-uses` machines** before it expires. It is **not** an identity: each machine gets its own credential, and the key is never stored on the PC.
   - New nodes are **pending** until approved (`POST /admin/nodes/{id}/approve`), unless the key was created with `--auto-approve`.
   - **Revoke** the key once the wave is done (`POST /admin/enrollment-keys/{id}/revoke`). That stops new enrollments; already-enrolled nodes are unaffected.
3. **Reboot-to-restore products (e.g. Deep Freeze):** put `C:\ProgramData\UDCS` in a ThawSpace or an exclusion, or every reboot will discard the node's identity and checkpoints. Align any "restart when idle" task with UDCS policy, because idle time is exactly when UDCS runs.
4. **Power policy:** the agent never keeps a PC awake. If you want overnight compute, configure that in your normal power or GPO policy.

## Install with the MSI (recommended)

One file, `udcs-agent-<version>-x64.msi`, installs, upgrades and removes the agent. It shows up in "Apps & features" like any other program.

**One PC:** double-click the MSI. The wizard asks for:
- the controller URL;
- the lab enrollment key (hidden as you type);
- an optional campus CA file;
- an optional node name.

Leave the URL and the key empty to install now and enroll later.

**A whole lab, silently** (Intune Win32 or LOB app, ConfigMgr, or a GPO startup script):

```powershell
msiexec /i udcs-agent-0.1.0-x64.msi /qn CONTROLLER_URL=https://udcs.campus.edu:8443 ENROLLMENT_KEY=<lab key> CA_BUNDLE=\\deploy\campus-ca.pem /l*v C:\Windows\Temp\udcs-install.log
```

| Property | Meaning |
|---|---|
| `CONTROLLER_URL` | Enrolls the PC. If it is set, `ENROLLMENT_KEY` is needed too. Enrollment is skipped when the PC is already enrolled, so upgrades keep the node identity. |
| `ENROLLMENT_KEY` | The lab key. It is marked hidden and kept out of the MSI log. It is passed to the SYSTEM configuration step only, never written to disk. |
| `CA_BUNDLE` | Optional path to the campus CA (`.pem`). |
| `NODE_NAME` | Optional; the default is the computer name. |
| `REMOVEDATA=1` | Uninstall only: also delete `C:\ProgramData\UDCS\agent`, which holds the node identity, checkpoints and logs. |

**Detection rule** (Intune or ConfigMgr): MSI product code, or the service `UDCSAgent` existing.

**Upgrade:** install the newer MSI the same way. The old version is removed first, the service is stopped before any file is replaced, and the node identity, policy and checkpoints are kept.

**Uninstall:**
- `msiexec /x udcs-agent-0.1.0-x64.msi /qn` keeps the identity.
- Add `REMOVEDATA=1` to wipe the identity too.

Either way, the service, the logon helper and any UDCS gang firewall rules are removed.

**Failures:** if enrollment fails (wrong key, controller unreachable), the whole install rolls back and `msiexec` exits with 1603. Read the `/l*v` log for the reason.

**Code signing:** the MSI is built unsigned. Sign it with your organisation's code-signing certificate before distributing it, so that Windows SmartScreen and AppLocker trust it:

```powershell
signtool sign /fd SHA256 /tr <timestamp url> /td SHA256 /f <cert>.pfx udcs-agent-0.1.0-x64.msi
```

**Build the MSI** (build machine with the repository, `uv`, the .NET 8 SDK and WiX 5):

```powershell
dotnet tool restore
```
```powershell
uv run python tools/build_msi.py
```

The command prints the MSI path and its SHA-256. `tools/inspect_msi.ps1 <msi>` shows its install sequence and properties without installing it.

## Install with the script (alternative)

On a build machine with the repository and `uv`, from an elevated prompt:

```powershell
uv run python tools/package_agent.py "$env:ProgramFiles\UDCS-build\udcs-agent"
```

The installer refuses to copy from a folder that other accounts can change, or one reached through a junction or symbolic link, because everything in it runs as SYSTEM. A new folder such as `C:\build` can be modified by every signed-in user. Under `Program Files` only administrators can write from the moment the folder exists. Locking a folder down after building is not enough: a file opened while it was writable stays writable.

On a deployment share, only SYSTEM, Administrators or domain admins may have write access to the NTFS folder. The installer reads NTFS permissions, not share permissions. `-InstallDir` must be a folder inside `C:\Program Files\UDCS`.

On each lab PC (elevated; for example from Intune, ConfigMgr or a GPO startup script):

```powershell
$env:UDCS_ENROLLMENT_TOKEN = "<lab key>"
.\install-agent.ps1 -Staging \\deploy\udcs-agent -ControllerUrl https://udcs.campus.edu:8443 -CaBundle \\deploy\campus-ca.pem
```

`install-agent.ps1` is idempotent. Running it again upgrades in place, keeping the node identity, policy and checkpoints.

## Verify a machine

```powershell
Get-Service UDCSAgent
```

```powershell
& "C:\Program Files\UDCS\Agent\python\python.exe" -I "C:\Program Files\UDCS\Agent\run_agent.py" status
```

`status` prints the current protection level, the reasons for it, the coarse presence state, total / UDCS / non-UDCS usage, and per-workload state.

## Operate

| Task | How |
|---|---|
| Take a PC out of the pool temporarily | Admin API: `POST /admin/nodes/{id}/state {"admin_state":"maintenance"}`; or locally create `C:\ProgramData\UDCS\agent\maintenance.flag` |
| Remove a PC permanently | `POST /admin/nodes/{id}/revoke`; then `uninstall-agent.ps1 -RemoveData` |
| Re-image a PC | Revoke the old node, then reinstall with a lab key; it becomes a new node |
| Logs | `C:\ProgramData\UDCS\agent\logs\agent.log` (JSON lines, correlation ids); Windows Event Log (Application) for service start and stop |
| GPU execution-context diagnostic (E1) | create `C:\ProgramData\UDCS\agent\diagnostics\gpu-request`; the result appears in `gpu-result.json` within about 2 minutes |
| Uninstall | `uninstall-agent.ps1` (keeps identity) or `-RemoveData` (removes it) |

## Security notes for IT

- The service runs as **LocalSystem**, which it will need in Milestone 2 to launch workloads under a low-privilege account. To limit the risk, it executes only from admin-only paths, starts Python in isolated mode (`-I`: no environment-variable or user-site injection), opens no ports, and validates every controller message.
- Allowing `python.exe` in AppLocker or WDAC implicitly allows any `.py` file. Workload security therefore comes from the workload account's token and Job Object limits, not from application control.
- The session helper's pipe accepts only `FILE_WRITE_DATA` from interactive users. It cannot be used to create a rogue server instance, and the helper refuses to talk to any server that isn't in session 0.

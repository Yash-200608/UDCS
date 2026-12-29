"""AppContainer (lowbox) process isolation via Win32, for UDCS workloads.

How the boundary works (Windows access checks; verified by the probe tests, not assumed):
- An AppContainer process carries a *package SID* plus capability SIDs, and runs at
  low integrity. Every access check is made twice: once for the normal token, and
  once requiring that the object also grants the package SID, a capability the token
  holds, or ALL APPLICATION PACKAGES. Student profiles, the agent's data directory
  and other users' objects grant none of these, so access is denied by default.
- LPAC ("less privileged AppContainer", ALL_APPLICATION_PACKAGES opt-out) also ignores
  ALL APPLICATION PACKAGES grants, so only explicitly granted paths are reachable,
  plus the system files Windows grants to ALL RESTRICTED APPLICATION PACKAGES.
- No network capability is granted by default: no internet, no private network, no
  loopback. A gang rank (M6c) alone also holds `privateNetworkClientServer`, and only
  together with package-scoped firewall rules that block everything but its peers.
- The token is first restricted (DISABLE_MAX_PRIVILEGE, Administrators deny-only), so
  the workload holds no privilege of its parent. That matters when the parent is
  the LocalSystem service. There (ADR 0004) SYSTEM and every group outside a short
  allowlist are deny-only too, and grants name the agent's service SID instead.

Each workload gets its own AppContainer profile, and therefore its own package SID,
so workloads cannot read each other's directories. A shared *capability* SID grants
read/execute on the runtime (interpreter and catalog code) only.
"""

from __future__ import annotations

import ctypes
import subprocess
import threading
from collections.abc import Callable
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path

from udcs_agent.winplat import api
from udcs_agent.winplat.jobs import JobObject
from udcs_agent.winplat.launch import LaunchedProcess, _environment_block

_userenv = ctypes.WinDLL("userenv", use_last_error=True)
_advapi = ctypes.WinDLL("advapi32", use_last_error=True)
_kernelbase = ctypes.WinDLL("kernelbase", use_last_error=True)
_kernel32 = api.kernel32

PSID = ctypes.c_void_p
RUNTIME_CAPABILITY = "udcsWorkloadRuntime"
REGISTRY_READ_CAPABILITY = "registryRead"  # LPAC: lets Python start (ADR 0001)
# The only network capability a gang rank may hold (M6c). Never internetClient*.
PRIVATE_NETWORK_CAPABILITY = "privateNetworkClientServer"

PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x00020009
PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY = 0x0002000F
PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT = 0x01
EXTENDED_STARTUPINFO_PRESENT = 0x00080000
SE_GROUP_ENABLED = 0x00000004
DISABLE_MAX_PRIVILEGE = 0x1
TOKEN_ALL_NEEDED = 0x0001 | 0x0002 | 0x0008 | 0x0080 | 0x0100  # assign, dup, query, adj default
E_ALREADY_EXISTS = ctypes.c_long(0x800700B7).value
E_NOT_FOUND = ctypes.c_long(0x80070002).value
JobObjectBasicUIRestrictions = 4
UI_RESTRICT_ALL = 0xFF  # handles, clipboard r/w, system params, display, atoms, desktop, exit
READ_EXECUTE = 0x001200A9  # FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
MODIFY = 0x001301BF  # read, write, execute, delete (no WRITE_DAC / WRITE_OWNER)
INHERITED_ACE = 0x10
LOCAL_SYSTEM_SID = "S-1-5-18"
ADMINISTRATORS_SID = "S-1-5-32-544"
# The groups a restricted workload token keeps, with the grant SID (ADR 0004, measured).
WORKLOAD_GROUPS = ("S-1-5-32-545", "S-1-1-0")  # BUILTIN\Users, Everyone
AGENT_SERVICE_ACCOUNT = r"NT SERVICE\UDCSAgent"  # needs `sc sidtype UDCSAgent unrestricted`
SE_GROUP_USE_FOR_DENY_ONLY = 0x00000010
SE_GROUP_INTEGRITY = 0x00000020
LOW_INTEGRITY_RID = 0x1000
ALLOWED_PRIVILEGE_LUIDS = frozenset({23})  # SeChangeNotifyPrivilege
TokenIsAppContainer = 29
FILE_ATTRIBUTE_REPARSE_POINT = 0x400


class SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", PSID), ("Attributes", wintypes.DWORD)]


class SECURITY_CAPABILITIES(ctypes.Structure):
    _fields_ = [
        ("AppContainerSid", PSID),
        ("Capabilities", ctypes.POINTER(SID_AND_ATTRIBUTES)),
        ("CapabilityCount", wintypes.DWORD),
        ("Reserved", wintypes.DWORD),
    ]


class STARTUPINFOEXW(ctypes.Structure):
    _fields_ = [("StartupInfo", api.STARTUPINFOW), ("lpAttributeList", ctypes.c_void_p)]


class JOBOBJECT_BASIC_UI_RESTRICTIONS(ctypes.Structure):
    _fields_ = [("UIRestrictionsClass", wintypes.DWORD)]


def _proto(fn, restype, *argtypes):
    fn.restype = restype
    fn.argtypes = list(argtypes)


_proto(
    _userenv.CreateAppContainerProfile,
    ctypes.c_long,
    wintypes.LPCWSTR,
    wintypes.LPCWSTR,
    wintypes.LPCWSTR,
    ctypes.POINTER(SID_AND_ATTRIBUTES),
    wintypes.DWORD,
    ctypes.POINTER(PSID),
)
_proto(
    _userenv.DeriveAppContainerSidFromAppContainerName,
    ctypes.c_long,
    wintypes.LPCWSTR,
    ctypes.POINTER(PSID),
)
_proto(_userenv.DeleteAppContainerProfile, ctypes.c_long, wintypes.LPCWSTR)
_proto(
    _kernelbase.DeriveCapabilitySidsFromName,
    wintypes.BOOL,
    wintypes.LPCWSTR,
    ctypes.POINTER(ctypes.POINTER(PSID)),
    ctypes.POINTER(wintypes.DWORD),
    ctypes.POINTER(ctypes.POINTER(PSID)),
    ctypes.POINTER(wintypes.DWORD),
)
_proto(_advapi.ConvertSidToStringSidW, wintypes.BOOL, PSID, ctypes.POINTER(wintypes.LPWSTR))
_proto(_advapi.ConvertStringSidToSidW, wintypes.BOOL, wintypes.LPCWSTR, ctypes.POINTER(PSID))
_proto(_advapi.FreeSid, ctypes.c_void_p, PSID)
_proto(
    _advapi.OpenProcessToken,
    wintypes.BOOL,
    wintypes.HANDLE,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.HANDLE),
)
_proto(
    _advapi.GetTokenInformation,
    wintypes.BOOL,
    wintypes.HANDLE,
    ctypes.c_int,
    ctypes.c_void_p,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
)
_proto(
    _advapi.CreateRestrictedToken,
    wintypes.BOOL,
    wintypes.HANDLE,
    wintypes.DWORD,
    wintypes.DWORD,
    ctypes.POINTER(SID_AND_ATTRIBUTES),
    wintypes.DWORD,
    ctypes.c_void_p,
    wintypes.DWORD,
    ctypes.c_void_p,
    ctypes.POINTER(wintypes.HANDLE),
)
_proto(
    _advapi.CreateProcessAsUserW,
    wintypes.BOOL,
    wintypes.HANDLE,
    wintypes.LPCWSTR,
    wintypes.LPWSTR,
    ctypes.c_void_p,
    ctypes.c_void_p,
    wintypes.BOOL,
    wintypes.DWORD,
    ctypes.c_void_p,
    wintypes.LPCWSTR,
    ctypes.c_void_p,
    ctypes.POINTER(api.PROCESS_INFORMATION),
)
_proto(
    _kernel32.InitializeProcThreadAttributeList,
    wintypes.BOOL,
    ctypes.c_void_p,
    wintypes.DWORD,
    wintypes.DWORD,
    ctypes.POINTER(ctypes.c_size_t),
)
_proto(
    _kernel32.UpdateProcThreadAttribute,
    wintypes.BOOL,
    ctypes.c_void_p,
    wintypes.DWORD,
    ctypes.c_size_t,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_void_p,
    ctypes.c_void_p,
)
_proto(_kernel32.DeleteProcThreadAttributeList, None, ctypes.c_void_p)
_proto(_kernel32.LocalFree, ctypes.c_void_p, ctypes.c_void_p)
_proto(_kernel32.GetCurrentProcess, wintypes.HANDLE)
_proto(
    _kernel32.SetInformationJobObject,
    wintypes.BOOL,
    wintypes.HANDLE,
    ctypes.c_int,
    ctypes.c_void_p,
    wintypes.DWORD,
)


class AppContainerError(OSError):
    pass


def _hr_check(hr: int, what: str) -> None:
    if hr != 0:
        code = hr & 0xFFFFFFFF
        raise AppContainerError(code, f"{what} failed: HRESULT 0x{code:08X}")


def sid_to_string(sid: int) -> str:
    out = wintypes.LPWSTR()
    api.check(_advapi.ConvertSidToStringSidW(sid, ctypes.byref(out)), "ConvertSidToStringSidW")
    try:
        return out.value or ""
    finally:
        _kernel32.LocalFree(out)


class _Sid:
    """A PSID owned by us (freed with LocalFree)."""

    def __init__(self, text: str) -> None:
        self.ptr = PSID()
        api.check(_advapi.ConvertStringSidToSidW(text, ctypes.byref(self.ptr)), "ConvertStringSid")

    def close(self) -> None:
        if self.ptr:
            _kernel32.LocalFree(self.ptr)
            self.ptr = PSID()


# -- profiles and SIDs ----------------------------------------------------------------------


def ensure_profile(name: str) -> str:
    """Create (or reuse) the AppContainer profile `name`; return its package SID."""
    sid = PSID()
    hr = _userenv.CreateAppContainerProfile(name, name, "UDCS workload", None, 0, ctypes.byref(sid))
    if hr == E_ALREADY_EXISTS:
        _hr_check(
            _userenv.DeriveAppContainerSidFromAppContainerName(name, ctypes.byref(sid)),
            "DeriveAppContainerSidFromAppContainerName",
        )
    else:
        _hr_check(hr, "CreateAppContainerProfile")
    try:
        return sid_to_string(sid.value)
    finally:
        _advapi.FreeSid(sid)


def derive_package_sid(name: str) -> str:
    """The package SID Windows derives from a profile name. Creates nothing: the SID is a
    pure function of the name, so it can be known (and firewall rules scoped to it)
    before the profile exists."""
    sid = PSID()
    _hr_check(
        _userenv.DeriveAppContainerSidFromAppContainerName(name, ctypes.byref(sid)),
        "DeriveAppContainerSidFromAppContainerName",
    )
    try:
        return sid_to_string(sid.value)
    finally:
        _advapi.FreeSid(sid)


def delete_profile(name: str) -> None:
    hr = _userenv.DeleteAppContainerProfile(name)
    if hr not in (0, E_NOT_FOUND):
        _hr_check(hr, "DeleteAppContainerProfile")


def list_profiles(prefix: str) -> list[str]:
    """AppContainer profiles of the current user whose name starts with `prefix`.
    DeleteAppContainerProfile reports success even for unknown names, so this registry
    mapping is the reliable way to see which profiles exist."""
    import winreg

    key = (
        r"Software\Classes\Local Settings\Software\Microsoft\Windows"
        r"\CurrentVersion\AppContainer\Mappings"
    )
    names: list[str] = []
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as mappings:
            for i in range(winreg.QueryInfoKey(mappings)[0]):
                with winreg.OpenKey(mappings, winreg.EnumKey(mappings, i)) as entry:
                    try:
                        moniker = winreg.QueryValueEx(entry, "Moniker")[0]
                    except OSError:
                        continue
                if isinstance(moniker, str) and moniker.startswith(prefix):
                    names.append(moniker)
    except OSError:
        return []
    return sorted(names)


def capability_sid(name: str) -> str:
    """The capability SID Windows derives from a capability name (stable per name)."""
    groups = ctypes.POINTER(PSID)()
    caps = ctypes.POINTER(PSID)()
    n_groups, n_caps = wintypes.DWORD(), wintypes.DWORD()
    api.check(
        _kernelbase.DeriveCapabilitySidsFromName(
            name,
            ctypes.byref(groups),
            ctypes.byref(n_groups),
            ctypes.byref(caps),
            ctypes.byref(n_caps),
        ),
        "DeriveCapabilitySidsFromName",
    )
    try:
        if n_caps.value < 1:
            raise AppContainerError(0, f"no capability SID derived for {name!r}")
        return sid_to_string(caps[0])
    finally:
        for array, count in ((groups, n_groups.value), (caps, n_caps.value)):
            for i in range(count):
                _kernel32.LocalFree(array[i])
            _kernel32.LocalFree(array)


# -- filesystem grants ----------------------------------------------------------------------


def _open_for_dacl(path: Path, *, follow: bool):
    """A handle to change an ACL through. Unless `follow`, a link is opened itself."""
    import win32file

    flags = 0x02000000 | (0 if follow else 0x00200000)  # BACKUP_SEMANTICS, OPEN_REPARSE_POINT
    access = 0x00020000 | 0x00040000 | 0x0080  # READ_CONTROL, WRITE_DAC, READ_ATTRIBUTES
    return win32file.CreateFile(str(path), access, 0x7, None, 3, flags, None)  # OPEN_EXISTING


def _refuse_links(path: Path, handle, within: Path) -> None:
    """A workload can write in its folders, and one of them may have become a link since
    the last run. What the open handle really is must be a plain file or folder in `within`."""
    import win32file

    top = _open_for_dacl(within, follow=False)
    try:
        real = []
        for name, opened in ((within, top), (path, handle)):
            if win32file.GetFileInformationByHandle(opened)[0] & FILE_ATTRIBUTE_REPARSE_POINT:
                raise AppContainerError(0, f"grant refused: {name} is a link")
            final = win32file.GetFinalPathNameByHandle(opened, 0)
            real.append(final.rstrip("\\").casefold() + "\\")
    finally:
        top.Close()
    if not real[1].startswith(real[0]):
        raise AppContainerError(0, f"grant refused: {path} is a link out of {within}")


def grant(
    path: Path, sid: str, access: int, *, inherit: bool = True, within: Path | None = None
) -> None:
    """Add an allow ACE for `sid` on `path`, inherited by a directory's contents unless
    `inherit` is off. With `within`, links and anything outside that folder are refused:
    required for every path a workload can change. The check and the change use one handle."""
    import ntsecuritycon as con
    import pywintypes
    import win32security as ws

    what = ws.DACL_SECURITY_INFORMATION
    inheritable = con.OBJECT_INHERIT_ACE | con.CONTAINER_INHERIT_ACE
    try:
        handle = _open_for_dacl(path, follow=within is None)
        try:
            if within is not None:
                _refuse_links(path, handle, within)
            flags = inheritable if inherit and path.is_dir() else 0
            sd = ws.GetSecurityInfo(int(handle), ws.SE_FILE_OBJECT, what)
            dacl = sd.GetSecurityDescriptorDacl()
            target = ws.ConvertStringSidToSid(sid)
            for i in reversed(range(dacl.GetAceCount())):
                (ace_type, ace_flags), mask, ace_sid = dacl.GetAce(i)[:3]
                if ace_type != ws.ACCESS_ALLOWED_ACE_TYPE or ace_flags & INHERITED_ACE:
                    continue
                if ace_sid == target and mask == access:
                    if ace_flags & inheritable == flags:
                        return  # already granted
                    dacl.DeleteAce(i)  # the same grant with another reach: replaced
            dacl.AddAccessAllowedAceEx(ws.ACL_REVISION_DS, flags, access, target)
            ws.SetSecurityInfo(int(handle), ws.SE_FILE_OBJECT, what, None, None, dacl, None)
        finally:
            handle.Close()
    except pywintypes.error as exc:
        raise AppContainerError(exc.winerror, f"cannot grant access on {path}: {exc}") from exc


def revoke(path: Path, sid: str) -> None:
    """Remove every explicit ACE for `sid` from `path` (inherited copies follow)."""
    import win32security as ws

    if not path.exists():
        return
    sd = ws.GetNamedSecurityInfo(str(path), ws.SE_FILE_OBJECT, ws.DACL_SECURITY_INFORMATION)
    dacl = sd.GetSecurityDescriptorDacl()
    target = ws.ConvertStringSidToSid(sid)
    changed = False
    for i in reversed(range(dacl.GetAceCount())):
        (_ace_type, ace_flags), _mask, ace_sid = dacl.GetAce(i)
        if ace_sid == target and not ace_flags & INHERITED_ACE:
            dacl.DeleteAce(i)
            changed = True
    if changed:
        ws.SetNamedSecurityInfo(
            str(path), ws.SE_FILE_OBJECT, ws.DACL_SECURITY_INFORMATION, None, None, dacl, None
        )


# -- workload identity (ADR 0004) ----------------------------------------------------------
#
# An AppContainer access check also needs the normal half: the token's user and groups. In
# the LocalSystem service that half must not pass as SYSTEM, which is in every user hive's
# DACL (measured: the sandbox read the signed-in student's registry). So the token keeps
# only an allowlist of groups enabled, and what a workload may use names the agent's
# service SID. NEVER grant that SID on agent-private data: every workload holds it enabled.


class WorkloadIdentityError(AppContainerError):
    """The restricted workload token cannot be built or is not as designed. An OSError, so
    every launch path turns it into IsolationUnavailable; nothing is launched instead."""

    def __init__(self, reason: str) -> None:
        super().__init__(0, f"restricted workload token refused: {reason}")


@dataclass(frozen=True)
class TokenView:
    """A token's user and groups (SID -> attributes; the integrity label is apart), and what
    makes it a sandbox's. Privileges are LUIDs, held whether enabled or not."""

    user: str
    user_deny_only: bool
    groups: dict[str, int]
    appcontainer: bool = False
    integrity_rid: int = 0x4000
    privileges: frozenset[int] = frozenset()

    def is_enabled(self, sid: str) -> bool:
        attributes = self.groups.get(sid, 0)
        return bool(attributes & SE_GROUP_ENABLED) and not self.is_deny_only(sid)

    def is_deny_only(self, sid: str) -> bool:
        if sid == self.user and self.user_deny_only:
            return True
        return bool(self.groups.get(sid, 0) & SE_GROUP_USE_FOR_DENY_ONLY)


@dataclass(frozen=True)
class WorkloadIdentity:
    """How a restricted token is built: `grant_sid` is what the agent's grants name, and
    `must_deny` must be seen deny-only in the finished token."""

    grant_sid: str
    must_deny: frozenset[str] = frozenset()

    @property
    def enabled(self) -> frozenset[str]:
        return frozenset((*WORKLOAD_GROUPS, self.grant_sid))


def _view(token) -> TokenView:
    import win32security as ws

    user, user_attributes = ws.GetTokenInformation(token, ws.TokenUser)
    groups = {
        ws.ConvertSidToStringSid(sid): attributes & 0xFFFFFFFF
        for sid, attributes in ws.GetTokenInformation(token, ws.TokenGroups)
        if not attributes & SE_GROUP_INTEGRITY
    }
    label = ws.ConvertSidToStringSid(ws.GetTokenInformation(token, ws.TokenIntegrityLevel)[0])
    flag, size = wintypes.DWORD(), wintypes.DWORD()
    api.check(  # not supported by pywin32
        _advapi.GetTokenInformation(
            int(token), TokenIsAppContainer, ctypes.byref(flag), 4, ctypes.byref(size)
        ),
        "GetTokenInformation(TokenIsAppContainer)",
    )
    return TokenView(
        ws.ConvertSidToStringSid(user),
        bool(user_attributes & SE_GROUP_USE_FOR_DENY_ONLY),
        groups,
        appcontainer=bool(flag.value),
        integrity_rid=int(label.rsplit("-", 1)[1]),
        privileges=frozenset(p[0] for p in ws.GetTokenInformation(token, ws.TokenPrivileges)),
    )


def process_token(process: int) -> TokenView:
    """Read a process's token."""
    import pywintypes
    import win32security as ws

    try:
        return _view(ws.OpenProcessToken(int(process), ws.TOKEN_QUERY))
    except pywintypes.error as exc:
        raise WorkloadIdentityError(f"cannot read a process token: {exc}") from exc


def own_token() -> TokenView:
    return process_token(_kernel32.GetCurrentProcess())


def is_local_system() -> bool:
    """From the real token; raises (an OSError) if it cannot be read."""
    return own_token().user == LOCAL_SYSTEM_SID


def resolve_service_sid() -> str:
    import pywintypes
    import win32security as ws

    try:
        sid, _domain, _use = ws.LookupAccountName(None, AGENT_SERVICE_ACCOUNT)
    except pywintypes.error as exc:
        raise WorkloadIdentityError(f"cannot resolve {AGENT_SERVICE_ACCOUNT}: {exc}") from exc
    return ws.ConvertSidToStringSid(sid)


def service_identity(own: TokenView, resolve: Callable[[], str] | None = None) -> WorkloadIdentity:
    """The LocalSystem agent's workload identity, or WorkloadIdentityError if its token
    cannot carry the design."""
    sid = (resolve or resolve_service_sid)()
    if not sid.startswith("S-1-5-80-"):
        raise WorkloadIdentityError(f"{AGENT_SERVICE_ACCOUNT} is {sid}, not a service SID")
    if not own.is_enabled(sid):
        raise WorkloadIdentityError(
            f"the service SID {sid} is absent or not enabled in the agent's token "
            f"(sc sidtype must be unrestricted)"
        )
    for group in WORKLOAD_GROUPS:
        if not own.is_enabled(group):
            raise WorkloadIdentityError(f"{group} is not enabled in the agent's token")
    return WorkloadIdentity(sid, frozenset((LOCAL_SYSTEM_SID, ADMINISTRATORS_SID)))


def workload_identity() -> WorkloadIdentity | None:
    """The restricted identity for workloads when this process really is LocalSystem, read
    from its token; None for an interactive agent, which is never offered user code. It
    raises, and never returns None, if LocalSystem cannot provide it."""
    own = own_token()
    return service_identity(own) if own.user == LOCAL_SYSTEM_SID else None


def workload_grant_sid() -> str:
    """The SID that passes the normal half of the access check for a workload. For folders
    a workload may use only, never for agent-private data (ADR 0004 invariant 1)."""
    identity = workload_identity()
    return current_user_sid() if identity is None else identity.grant_sid


def sids_to_disable(own: TokenView, identity: WorkloadIdentity) -> list[str]:
    """The user and every group outside the allowlist, so a group nobody has seen before
    (a domain group on a joined PC) becomes deny-only, not enabled, by default."""
    return sorted({own.user, *own.groups} - identity.enabled)


def verify_workload_token(child: TokenView, identity: WorkloadIdentity) -> None:
    """Refuse a token that is not exactly the design: the allowlist enabled, everything
    else deny-only (merely disabled is not enough: a process can enable such a group)."""
    problems = [
        f"{sid} is not enabled"
        for sid in sorted(identity.enabled)
        if not (child.is_enabled(sid) or (sid == child.user and not child.user_deny_only))
    ]
    others = ({child.user, *child.groups} | identity.must_deny) - identity.enabled
    problems += [f"{s} is not deny-only" for s in sorted(others) if not child.is_deny_only(s)]
    if not child.appcontainer:
        problems.append("not an AppContainer")
    if child.integrity_rid > LOW_INTEGRITY_RID:
        problems.append(f"integrity level {child.integrity_rid:#x}")
    if extra := child.privileges - ALLOWED_PRIVILEGE_LUIDS:
        problems.append(f"holds privileges {sorted(extra)}")
    if problems:
        raise WorkloadIdentityError("; ".join(problems))


# -- launch ------------------------------------------------------------------------------------


@dataclass(frozen=True)
class SandboxSpec:
    package_sid: str
    capability_sids: tuple[str, ...] = ()
    lpac: bool = True  # also ignore ALL APPLICATION PACKAGES grants


def _fix_owner_and_default_dacl(token: int, package_sid: str, grant_sid: str | None) -> None:
    """An elevated administrator's (and LocalSystem's) token names the Administrators
    group as owner and in its default DACL. With that group deny-only, the new process
    cannot open its own process and thread objects, so its DLLs fail to initialise
    (0xC0000142, measured on the CI runner). Owner and default DACL are therefore set to
    the user SID, SYSTEM and the workload's own package SID. In a restricted token
    (`grant_sid`) the user is deny-only as well, so the DACL names the grant SID instead
    (without it: 0xC0000142 again, measured). The owner stays the user."""
    import ntsecuritycon as con
    import win32security as ws

    user_sid, _attrs = ws.GetTokenInformation(token, ws.TokenUser)
    ws.SetTokenInformation(token, ws.TokenOwner, user_sid)
    dacl = ws.ACL()
    for sid in (
        user_sid if grant_sid is None else ws.ConvertStringSidToSid(grant_sid),
        ws.ConvertStringSidToSid(LOCAL_SYSTEM_SID),
        ws.ConvertStringSidToSid(package_sid),
    ):
        dacl.AddAccessAllowedAce(ws.ACL_REVISION, con.GENERIC_ALL, sid)
    ws.SetTokenInformation(token, ws.TokenDefaultDacl, dacl)


def current_user_sid() -> str:
    """The agent's own user SID: SYSTEM for the service, the user otherwise."""
    import win32api
    import win32security as ws

    token = ws.OpenProcessToken(win32api.GetCurrentProcess(), ws.TOKEN_QUERY)
    return ws.ConvertSidToStringSid(ws.GetTokenInformation(token, ws.TokenUser)[0])


def _restricted_token(package_sid: str, identity: WorkloadIdentity | None) -> wintypes.HANDLE:
    """No privileges and Administrators deny-only; with an identity, also the user and every
    group outside its allowlist."""
    import pywintypes

    disable = [ADMINISTRATORS_SID] if identity is None else sids_to_disable(own_token(), identity)
    own = wintypes.HANDLE()
    api.check(
        _advapi.OpenProcessToken(
            _kernel32.GetCurrentProcess(), TOKEN_ALL_NEEDED, ctypes.byref(own)
        ),
        "OpenProcessToken",
    )
    sids: list[_Sid] = []
    try:
        sids += [_Sid(s) for s in disable]
        array = (SID_AND_ATTRIBUTES * len(sids))(*[SID_AND_ATTRIBUTES(s.ptr, 0) for s in sids])
        restricted = wintypes.HANDLE()
        api.check(
            _advapi.CreateRestrictedToken(
                own,
                DISABLE_MAX_PRIVILEGE,
                len(sids),
                array,
                0,
                None,
                0,
                None,
                ctypes.byref(restricted),
            ),
            "CreateRestrictedToken",
        )
        try:
            _fix_owner_and_default_dacl(
                restricted.value, package_sid, None if identity is None else identity.grant_sid
            )
        except pywintypes.error as exc:
            api.CloseHandle(restricted)
            raise AppContainerError(exc.winerror, f"token owner or DACL: {exc}") from exc
        except Exception:
            api.CloseHandle(restricted)
            raise
        return restricted
    finally:
        for sid in sids:
            sid.close()
        api.CloseHandle(own)


# -- private window station / desktop -------------------------------------------------------
#
# AppContainer processes need access to the window station and desktop they start on, or
# user32 initialisation fails (STATUS_DLL_INIT_FAILED, 0xC0000142). The interactive
# WinSta0 grants AppContainers access; a service's session-0 window station does not.
# CI (a service-hosted runner) hit exactly this. So workloads get their own window
# station and desktop where possible, and a private desktop otherwise, with access granted
# only to the UDCS runtime capability. They are then also off the student's desktop.

_user32 = ctypes.WinDLL("user32", use_last_error=True)
_proto(
    _user32.CreateWindowStationW,
    wintypes.HANDLE,
    wintypes.LPCWSTR,
    wintypes.DWORD,
    wintypes.DWORD,
    ctypes.c_void_p,
)
_proto(_user32.GetProcessWindowStation, wintypes.HANDLE)
_proto(_user32.SetProcessWindowStation, wintypes.BOOL, wintypes.HANDLE)
_proto(
    _user32.CreateDesktopW,
    wintypes.HANDLE,
    wintypes.LPCWSTR,
    ctypes.c_void_p,
    ctypes.c_void_p,
    wintypes.DWORD,
    wintypes.DWORD,
    ctypes.c_void_p,
)
_proto(
    _user32.GetUserObjectInformationW,
    wintypes.BOOL,
    wintypes.HANDLE,
    ctypes.c_int,
    ctypes.c_void_p,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
)
_WINSTA_ALL = 0x37F | 0x000F0000
_DESKTOP_ALL = 0x01FF | 0x000F0000
# What a windowless workload needs: enough for user32/gdi32 initialisation, no more.
# Shared (service) window station: enumdesktops, readattributes, global atoms, enumerate,
# READ_CONTROL. No clipboard, no screen reading, no desktop creation.
_WINSTA_FOR_WORKLOADS = 0x0001 | 0x0002 | 0x0020 | 0x0100 | 0x00020000
# Only UDCS workloads live on this private desktop, so they get full rights to it (user32
# initialisation failed with narrower masks, measured). Nothing of the student or service.
_DESKTOP_FOR_WORKLOADS = _DESKTOP_ALL
_desktop_state: dict[str, object] = {}
_desktop_lock = threading.Lock()  # launches (governor) and detection (controller thread)


def _object_name(handle: int) -> str:
    buf = ctypes.create_unicode_buffer(256)
    needed = wintypes.DWORD()
    api.check(
        _user32.GetUserObjectInformationW(handle, 2, buf, ctypes.sizeof(buf), ctypes.byref(needed)),
        "GetUserObjectInformationW",
    )
    return buf.value


def _grant_window_object(handle: int, sid: str, mask: int) -> None:
    import pywintypes
    import win32security as ws

    what = ws.DACL_SECURITY_INFORMATION
    try:
        sd = ws.GetSecurityInfo(int(handle), ws.SE_WINDOW_OBJECT, what)
        dacl = sd.GetSecurityDescriptorDacl()
        dacl.AddAccessAllowedAce(ws.ACL_REVISION, mask, ws.ConvertStringSidToSid(sid))
        ws.SetSecurityInfo(int(handle), ws.SE_WINDOW_OBJECT, what, None, None, dacl, None)
    except pywintypes.error as exc:  # an OSError, so the launch is refused, not crashed
        raise AppContainerError(exc.winerror, f"window station or desktop grant: {exc}") from exc


def workload_desktop(capability: str, *, name: str = "UDCSWorkloads") -> str:
    """`winsta\\desktop` for workloads, created once per process. Handles stay open for
    the life of the agent (closing the last one destroys the object)."""
    identity = workload_identity()
    with _desktop_lock:
        path = _desktop_state.get("path")
        if not isinstance(path, str):
            path = _create_workload_desktop(capability, name)
        if identity is not None:
            _admit_to_desktop(identity.grant_sid)
    return path


def _admit_to_desktop(grant_sid: str) -> None:
    """A restricted token passes the normal half here only through its grant SID. Only our
    own objects are changed: on a shared window station a launch fails instead."""
    admitted = _desktop_state.setdefault("admitted", set())
    if grant_sid in admitted:
        return
    if _desktop_state["private_station"]:
        _grant_window_object(_desktop_state["winsta"], grant_sid, _WINSTA_ALL)
    _grant_window_object(_desktop_state["desktop"], grant_sid, _DESKTOP_FOR_WORKLOADS)
    admitted.add(grant_sid)


def _create_workload_desktop(capability: str, name: str) -> str:
    winsta = _user32.CreateWindowStationW(name, 0, _WINSTA_ALL, None)
    own_winsta = bool(winsta)
    if own_winsta:  # LocalSystem (the service): a private window station
        _grant_window_object(winsta, capability, _WINSTA_ALL)  # holds only workloads
        previous = _user32.GetProcessWindowStation()
        api.check(_user32.SetProcessWindowStation(winsta), "SetProcessWindowStation")
        try:
            desktop = _user32.CreateDesktopW("Workloads", None, None, 0, _DESKTOP_ALL, None)
        finally:
            _user32.SetProcessWindowStation(previous)
        station_name = name
    else:  # no right to create window stations: a private desktop on the current one
        current = _user32.GetProcessWindowStation()
        station_name = _object_name(current)
        if station_name.lower() != "winsta0":
            # A service's window station (e.g. Service-0x0-3e7$) grants AppContainers
            # nothing. The interactive WinSta0 already does, and the student's window
            # station is never modified.
            _grant_window_object(current, capability, _WINSTA_FOR_WORKLOADS)
        desktop = _user32.CreateDesktopW(name, None, None, 0, _DESKTOP_ALL, None)
    if not desktop:
        raise api.WinApiError("CreateDesktopW")
    _grant_window_object(desktop, capability, _DESKTOP_FOR_WORKLOADS)
    path = f"{station_name}\\{'Workloads' if own_winsta else name}"
    _desktop_state.update(path=path, winsta=winsta, desktop=desktop, private_station=own_winsta)
    return path


def set_ui_restrictions(job: JobObject) -> None:
    """No clipboard, desktop, global atoms or handles of other processes' windows."""
    limits = JOBOBJECT_BASIC_UI_RESTRICTIONS(UI_RESTRICT_ALL)
    api.check(
        _kernel32.SetInformationJobObject(
            job.handle, JobObjectBasicUIRestrictions, ctypes.byref(limits), ctypes.sizeof(limits)
        ),
        "SetInformationJobObject(UI restrictions)",
    )


def launch_in_appcontainer(
    argv: list[str],
    job: JobObject,
    sandbox: SandboxSpec,
    *,
    cwd: Path,
    env: dict[str, str],
    memory_priority: int = api.MEMORY_PRIORITY_VERY_LOW,
    desktop: str | None = None,
) -> LaunchedProcess:
    """Create the process suspended, inside the AppContainer *and* the job, then resume.
    Any failure raises: there is no fallback to an unrestricted process. In the LocalSystem
    service the token is the restricted one of ADR 0004, for every caller, and is read back
    from the suspended process before it may run."""
    identity = workload_identity()
    if not argv or not Path(argv[0]).is_absolute():
        raise ValueError("argv[0] must be an absolute executable path (no PATH search)")
    # Windows derives the container's own folder from these. Without them process creation
    # fails with ERROR_ENVVAR_NOT_FOUND (203), measured on build 22000. They name the
    # *parent's* profile; the container still cannot access it (no grant to its SID).
    import os

    env = dict(env)
    for key in ("USERPROFILE", "LOCALAPPDATA"):
        if key not in env and key in os.environ:
            env[key] = os.environ[key]
    package = _Sid(sandbox.package_sid)
    caps = [_Sid(s) for s in sandbox.capability_sids]
    token = _restricted_token(sandbox.package_sid, identity)
    attr_list = None
    info = api.PROCESS_INFORMATION()
    try:
        cap_array = (SID_AND_ATTRIBUTES * max(1, len(caps)))(
            *[SID_AND_ATTRIBUTES(c.ptr, SE_GROUP_ENABLED) for c in caps]
        )
        security = SECURITY_CAPABILITIES(package.ptr, cap_array if caps else None, len(caps), 0)
        opt_out = wintypes.DWORD(PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT)
        count = 2 if sandbox.lpac else 1
        size = ctypes.c_size_t()
        _kernel32.InitializeProcThreadAttributeList(None, count, 0, ctypes.byref(size))
        attr_list = ctypes.create_string_buffer(size.value)
        api.check(
            _kernel32.InitializeProcThreadAttributeList(attr_list, count, 0, ctypes.byref(size)),
            "InitializeProcThreadAttributeList",
        )
        api.check(
            _kernel32.UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                ctypes.byref(security),
                ctypes.sizeof(security),
                None,
                None,
            ),
            "UpdateProcThreadAttribute(security capabilities)",
        )
        if sandbox.lpac:
            api.check(
                _kernel32.UpdateProcThreadAttribute(
                    attr_list,
                    0,
                    PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
                    ctypes.byref(opt_out),
                    ctypes.sizeof(opt_out),
                    None,
                    None,
                ),
                "UpdateProcThreadAttribute(LPAC)",
            )
        startup = STARTUPINFOEXW()
        startup.StartupInfo.cb = ctypes.sizeof(startup)
        startup.lpAttributeList = ctypes.cast(attr_list, ctypes.c_void_p)
        desktop_name = ctypes.create_unicode_buffer(desktop) if desktop else None
        if desktop_name is not None:
            startup.StartupInfo.lpDesktop = ctypes.cast(desktop_name, wintypes.LPWSTR)
        command_line = ctypes.create_unicode_buffer(subprocess.list2cmdline(argv))
        block = _environment_block(env)
        flags = (
            api.CREATE_SUSPENDED
            | api.CREATE_NO_WINDOW
            | api.CREATE_NEW_PROCESS_GROUP
            | api.CREATE_UNICODE_ENVIRONMENT
            | api.IDLE_PRIORITY_CLASS
            | EXTENDED_STARTUPINFO_PRESENT
        )
        api.check(
            _advapi.CreateProcessAsUserW(
                token,
                argv[0],
                command_line,
                None,
                None,
                False,  # no handle inheritance
                flags,
                ctypes.cast(block, ctypes.c_void_p),
                str(cwd),
                ctypes.byref(startup),
                ctypes.byref(info),
            ),
            "CreateProcessAsUserW(AppContainer)",
        )
    finally:
        if attr_list is not None:
            _kernel32.DeleteProcThreadAttributeList(attr_list)
        api.CloseHandle(token)
        package.close()
        for c in caps:
            c.close()
    try:
        if identity is not None:
            verify_workload_token(process_token(info.hProcess), identity)
        job.assign(info.hProcess)
        api.SetProcessPriorityBoost(info.hProcess, True)
        priority = api.MEMORY_PRIORITY_INFORMATION(memory_priority)
        api.SetProcessInformation(
            info.hProcess,
            api.ProcessMemoryPriority,
            ctypes.byref(priority),
            ctypes.sizeof(priority),
        )
        if api.ResumeThread(info.hThread) == 0xFFFFFFFF:
            raise api.WinApiError("ResumeThread")
    except BaseException:
        api.TerminateProcess(info.hProcess, 1)
        api.TerminateJobObject(job.handle, 1)
        api.CloseHandle(info.hProcess)
        raise
    finally:
        api.CloseHandle(info.hThread)
    return LaunchedProcess(pid=int(info.dwProcessId), handle=info.hProcess)

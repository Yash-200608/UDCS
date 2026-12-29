"""Verify the agent's data directory is controlled only by SYSTEM / Administrators.

A LocalSystem service writing into a directory that a student controls (owner,
write/WRITE_DAC ACE, or a planted junction) is a local privilege escalation. The
service refuses to lend resources if this check fails.

The folders workloads write in are the one exception: there the agent itself grants a
workload's package SID and its own service SID (ADR 0004), and an agent that restarts
finds those grants on whatever the last run left. Both are accepted there and nowhere
else: a service-SID write grant on private data must still be reported.
"""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Callable
from pathlib import Path

import ntsecuritycon as con
import win32security

_TRUSTED = {
    "S-1-5-18",  # SYSTEM
    "S-1-5-32-544",  # Administrators
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",  # TrustedInstaller
}
_WRITE_MASK = (
    con.FILE_WRITE_DATA
    | con.FILE_APPEND_DATA
    | con.FILE_WRITE_EA
    | con.FILE_WRITE_ATTRIBUTES
    | con.FILE_DELETE_CHILD
    | con.DELETE
    | con.WRITE_DAC
    | con.WRITE_OWNER
    | con.GENERIC_WRITE
    | con.GENERIC_ALL
)


# One container's package SID; not S-1-15-2-1/-2 (all application packages).
_PACKAGE_SID = re.compile(r"S-1-15-2(-\d+){7}")
_STAGING_WRITABLE = {"out", "state", "logs", "tmp"}  # WorkloadSpec.writable()


def _workloads_write_here(parts: tuple[str, ...], is_dir: bool) -> bool:
    """Is this path (relative to the data directory) a folder granted to one workload, or
    inside one? workloads/<id>/ and staging/<job>/{out,state,logs,tmp}/."""
    if parts[0] == "workloads" and len(parts) >= 2:
        # workloads/requests is the agent's own queue; files beside the folders are its too.
        return parts[1].lower() != "requests" and (is_dir or len(parts) > 2)
    if parts[0] == "staging" and len(parts) >= 3:
        return parts[2] in _STAGING_WRITABLE and (is_dir or len(parts) > 3)
    return False


def _service_sid() -> str | None:
    from udcs_agent.winplat.appcontainer import WorkloadIdentityError, resolve_service_sid

    try:
        return resolve_service_sid()
    except WorkloadIdentityError:
        return None  # nothing extra is accepted


def _problem(path: Path, workload_sid: Callable[[str], bool] | None = None) -> str | None:
    if os.lstat(path).st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return f"{path} is a reparse point (junction/symlink)"
    sd = win32security.GetNamedSecurityInfo(
        str(path),
        win32security.SE_FILE_OBJECT,
        win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION,
    )
    owner = win32security.ConvertSidToStringSid(sd.GetSecurityDescriptorOwner())
    if owner not in _TRUSTED:
        return f"{path} is owned by {owner}"
    dacl = sd.GetSecurityDescriptorDacl()
    if dacl is None:
        return f"{path} has a NULL DACL (everyone has full access)"
    for i in range(dacl.GetAceCount()):
        (ace_type, _flags), mask, sid = dacl.GetAce(i)[:3]
        if ace_type != win32security.ACCESS_ALLOWED_ACE_TYPE:
            continue
        sid_text = win32security.ConvertSidToStringSid(sid)
        if workload_sid is not None and workload_sid(sid_text):
            continue
        if sid_text not in _TRUSTED and mask & _WRITE_MASK:
            return f"{path} grants write access to {sid_text}"
    return None


def insecure_reason(data_dir: Path) -> str | None:
    """None if the data dir, its parent and everything inside are admin-only, apart from
    the workloads' own grants on their own folders."""
    for candidate in (data_dir.parent, data_dir):
        reason = _problem(candidate)
        if reason:
            return reason
    service = _service_sid()

    def workload_sid(sid: str) -> bool:
        return sid == service or _PACKAGE_SID.fullmatch(sid) is not None

    for root, dirs, files in os.walk(data_dir):
        folder = Path(root).relative_to(data_dir).parts
        for names, is_dir in ((dirs, True), (files, False)):
            for name in names:
                theirs = _workloads_write_here((*folder, name), is_dir)
                reason = _problem(Path(root) / name, workload_sid if theirs else None)
                if reason:
                    return reason
    return None

from __future__ import annotations

from pathlib import Path

import pytest
from udcs_server import winops as w

SVC = w.ServiceDef(
    name="UDCSPortal",
    display_name="UDCS Portal",
    description="d",
    command='"C:\\P\\python.exe" -I "C:\\P\\run_service.py" UDCSPortal',
    depends_on=("UDCSController",),
)


def test_icacls_replaces_inheritance_and_grants():
    args = w.icacls_args(Path(r"C:\D"), [w.Grant("NT SERVICE\\UDCSPortal", "M")])
    assert args == [
        "icacls",
        r"C:\D",
        "/inheritance:r",
        "/grant:r",
        "*S-1-5-18:(OI)(CI)(F)",
        "/grant:r",
        "*S-1-5-32-544:(OI)(CI)(F)",
        "/grant:r",
        "NT SERVICE\\UDCSPortal:(OI)(CI)(M)",
    ]


def test_sc_create_and_config():
    create = w.sc_create_args(SVC, exists=False)
    assert create[:3] == ["sc.exe", "create", "UDCSPortal"]
    assert create[create.index("obj=") + 1] == "NT SERVICE\\UDCSPortal"
    assert create[create.index("start=") + 1] == "delayed-auto"
    assert create[create.index("depend=") + 1] == "UDCSController"
    assert w.sc_create_args(SVC, exists=True)[1] == "config"


def test_failure_actions_10_30_60():
    assert "restart/10000/restart/30000/restart/60000" in w.sc_failure_args("X")


def test_firewall_rule_args():
    args = w.firewall_add_args(w.FirewallRule("UDCS Console (TCP 8444)", 8444, "localsubnet"))
    assert "profile=any" in args and "remoteip=localsubnet" in args and "localport=8444" in args


def test_certutil_delete_only_takes_a_thumbprint():
    assert w.certutil_del_root_args("A" * 40)[-1] == "A" * 40
    with pytest.raises(ValueError):
        w.certutil_del_root_args("* /f")


def test_parse_netstat():
    text = (
        "  Proto  Local Address          Foreign Address        State           PID\n"
        "  TCP    0.0.0.0:443            0.0.0.0:0              LISTENING       4\n"
        "  TCP    [::]:8443              [::]:0                 LISTENING       812\n"
        "  TCP    10.0.0.2:51000         1.2.3.4:443            ESTABLISHED     99\n"
    )
    assert w.parse_netstat_listeners(text) == {443: 4, 8443: 812}


def test_parse_tasklist():
    assert w.parse_tasklist_name('"httpd.exe","812","Services","0","9,000 K"\n') == "httpd.exe"
    assert w.parse_tasklist_name("INFO: No tasks are running\n") is None


def test_no_msi_format_characters_in_any_command():
    """None of these strings pass through MSI formatting, but keep them clean anyway."""
    cmds = [
        w.sc_create_args(SVC, exists=False),
        w.firewall_add_args(w.FirewallRule("UDCS Portal (TCP 443)", 443, "any")),
        w.icacls_args(Path(r"C:\D"), []),
    ]
    for cmd in cmds:
        for part in cmd:
            assert "{" not in part and "}" not in part


def test_parse_netstat_localized_state_word():
    text = (
        "  TCP    0.0.0.0:443            0.0.0.0:0              ABH\u00d6REN        4\n"
        "  TCP    [::]:8444              [::]:0                 \u00c9COUTE         77\n"
        "  TCP    10.0.0.2:51000         1.2.3.4:443            HERGESTELLT    99\n"
    )
    assert w.parse_netstat_listeners(text) == {443: 4, 8444: 77}


def test_secure_root_commands_take_ownership_and_reset():
    cmds = w.secure_root_commands(Path(r"C:\PD\UDCS\Server"))
    assert cmds[0] == [
        "icacls",
        r"C:\PD\UDCS\Server",
        "/setowner",
        "*S-1-5-32-544",
        "/T",
        "/C",
        "/L",
    ]
    assert cmds[1] == ["icacls", r"C:\PD\UDCS\Server", "/reset", "/T", "/C", "/L"]
    assert cmds[2][:3] == ["icacls", r"C:\PD\UDCS\Server", "/inheritance:r"]


def test_file_acl_gives_system_and_admins_full_without_inheritance_flags():
    # (OI)(CI) on a file leaves the ACE without effect on the file itself: SYSTEM and
    # Administrators lost all access to setup-code.txt and the .env files on a real install.
    args = w.icacls_args(
        Path(r"C:\PD\setup-code.txt"), [w.Grant("*S-1-5-80-1", "D", inherit=False)], directory=False
    )
    assert args == [
        "icacls",
        r"C:\PD\setup-code.txt",
        "/inheritance:r",
        "/grant:r",
        "*S-1-5-18:(F)",
        "/grant:r",
        "*S-1-5-32-544:(F)",
        "/grant:r",
        "*S-1-5-80-1:(D)",
    ]


def test_directory_acl_keeps_inheritable_base_grants():
    args = w.icacls_args(Path(r"C:\PD\config"), [], directory=True)
    assert "*S-1-5-18:(OI)(CI)(F)" in args and "*S-1-5-32-544:(OI)(CI)(F)" in args


def test_file_acl_rejects_inheritable_grants():
    with pytest.raises(ValueError):
        w.icacls_args(Path(r"C:\PD\a.env"), [w.Grant("*S-1-5-80-1", "R")], directory=False)


def test_real_set_acl_uses_file_form_for_files(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(w, "_run", lambda args, **kw: seen.append(args))
    f = tmp_path / "x.env"
    f.write_text("a")
    w.RealWinOps().set_acl(f, [w.Grant("*S-1-5-80-1", "R", inherit=False)])
    w.RealWinOps().set_acl(tmp_path, [])
    assert "*S-1-5-18:(F)" in seen[0]
    assert "*S-1-5-18:(OI)(CI)(F)" in seen[1]

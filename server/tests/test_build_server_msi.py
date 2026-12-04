from __future__ import annotations

import base64
import importlib.util
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
WXS = (ROOT / "installer" / "windows" / "UDCSServer.wxs").read_text(encoding="utf-8")
AGENT_WXS = (ROOT / "installer" / "windows" / "UDCSAgent.wxs").read_text(encoding="utf-8")


def _tool():
    path = ROOT / "tools" / "build_server_msi.py"
    spec = importlib.util.spec_from_file_location("build_server_msi", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _upgrade_code(text: str) -> str:
    return re.search(r'UpgradeCode="([0-9A-F-]{36})"', text).group(1)


def test_wxs_has_new_upgrade_code_not_agent():
    assert _upgrade_code(WXS) != _upgrade_code(AGENT_WXS)


def test_wxs_major_upgrade_after_install_validate():
    assert 'MajorUpgrade Schedule="afterInstallValidate"' in WXS


def test_no_brackets_in_custom_action_values_except_property_refs():
    for value in re.findall(r'<SetProperty Id="\w*Server\w*"[^>]*Value="([^"]*)"', WXS):
        stripped = re.sub(r"\[[A-Za-z0-9_]+\]", "", value)
        assert "[" not in stripped and "]" not in stripped, value
        assert "{" not in stripped and "}" not in stripped, value


def test_database_url_hidden_and_configure_hides_target():
    assert re.search(r'<Property Id="DATABASE_URL"[^>]*Hidden="yes"', WXS)
    assert re.search(r'<CustomAction Id="ConfigureServer"[^>]*HideTarget="yes"', WXS)


def test_custom_actions_are_quiet_exec_as_system():
    for ca in re.findall(r'<CustomAction Id="(\w*Server\w*)"[^>]*>', WXS):
        tag = re.search(rf'<CustomAction Id="{ca}"[^>]*>', WXS).group(0)
        assert (
            re.search(r'DllEntry="Wix(Quiet|Silent)Exec64"', tag) and 'Impersonate="no"' in tag
        ), ca


def test_stop_script_round_trips_and_has_no_quotes_problem():
    tool = _tool()
    script = base64.b64decode(tool.encoded(tool.STOP_SCRIPT)).decode("utf-16-le")
    assert "UDCSController" in script and "Stop-Service" in script


@pytest.mark.parametrize("bad", ["1.2", "256.0.0", "1.2.3.4.5", "1.2.x"])
def test_msi_version_rejects_bad_versions(bad):
    with pytest.raises(SystemExit):
        _tool().msi_version(bad)


def test_failed_fresh_install_rolls_back_configure():
    tag = re.search(r'<CustomAction Id="RollbackServer"[^>]*>', WXS).group(0)
    assert 'Execute="rollback"' in tag and 'Impersonate="no"' in tag
    assert re.search(r'<Custom Action="RollbackServer" Before="ConfigureServer"', WXS)


def test_configure_runs_silently_so_its_command_line_is_never_logged():
    tag = re.search(r'<CustomAction Id="ConfigureServer"[^>]*>', WXS).group(0)
    assert 'DllEntry="WixSilentExec64"' in tag

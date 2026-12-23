"""install-agent.ps1 safety checks, run without elevation.

The script itself needs an elevated PowerShell and changes the machine, so these tests
load only its functions (and the trusted-SID list) from the script's syntax tree and
call them against folders under tmp_path.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell script")

SCRIPT = Path(__file__).resolve().parents[1] / "infrastructure" / "windows" / "install-agent.ps1"
SYSTEM32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
POWERSHELL = SYSTEM32 / "WindowsPowerShell" / "v1.0" / "powershell.exe"
USERS = "*S-1-5-32-545"  # BUILTIN\Users: any student account

_LOAD = r"""
$ErrorActionPreference = 'Stop'
$tokens = $null; $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile('{script}', [ref]$tokens, [ref]$errors)
if ($errors) {{ throw $errors[0].Message }}
foreach ($node in $ast.EndBlock.Statements) {{
    $isFunction = $node -is [Management.Automation.Language.FunctionDefinitionAst]
    $isList = $node.Extent.Text.StartsWith('$TrustedOwners')
    if ($isFunction -or $isList) {{ . ([scriptblock]::Create($node.Extent.Text)) }}
}}
"""


def _ps(tmp_path: Path, body: str) -> subprocess.CompletedProcess:
    harness = tmp_path / "harness.ps1"
    harness.write_text(_LOAD.format(script=SCRIPT) + body, encoding="utf-8-sig")
    argv = [str(POWERSHELL), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(harness)]
    # Without an inherited PSModulePath, Windows PowerShell builds its own.
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    return subprocess.run(argv, capture_output=True, text=True, timeout=120, env=env)  # noqa: S603


def _grant(path: Path, rule: str) -> None:
    argv = [str(SYSTEM32 / "icacls.exe"), str(path), "/grant", rule, "/Q"]
    subprocess.run(argv, check=True, capture_output=True, timeout=60)  # noqa: S603


def _staging(tmp_path: Path) -> Path:
    staging = tmp_path / "drop" / "udcs-agent"
    (staging / "site").mkdir(parents=True)
    (staging / "run_service.py").write_text("", encoding="utf-8")
    (staging / "site" / "module.py").write_text("", encoding="utf-8")
    return staging


def test_an_inherited_module_path_does_not_break_the_harness(tmp_path, monkeypatch):
    """CI starts pytest from PowerShell 7, whose modules Windows PowerShell cannot load."""
    module = tmp_path / "modules" / "Microsoft.PowerShell.Security"
    module.mkdir(parents=True)
    (module / "Microsoft.PowerShell.Security.psd1").write_text(
        "@{ ModuleVersion = '7.0.0.0'; PowerShellVersion = '7.0'; CmdletsToExport = 'Get-Acl' }",
        encoding="utf-8",
    )
    monkeypatch.setenv("PSModulePath", str(module.parent))
    result = _ps(tmp_path, f"Get-Acl -LiteralPath '{tmp_path}' | Out-Null")
    assert result.returncode == 0, result.stdout + result.stderr


def test_junction_is_moved_aside_without_changing_its_target(tmp_path):
    target = tmp_path / "victim"
    target.mkdir()
    (target / "keep.txt").write_text("x", encoding="utf-8")
    link = tmp_path / "UDCS"
    log = tmp_path / "icacls.log"
    result = _ps(
        tmp_path,
        rf"""
New-Item -ItemType Junction -Path '{link}' -Target '{target}' | Out-Null
function icacls {{
    $item = Get-Item -LiteralPath $args[0] -Force
    $isLink = [bool]($item.Attributes -band [IO.FileAttributes]::ReparsePoint)
    Add-Content -LiteralPath '{log}' -Value "$isLink $($args[1])"
    $global:LASTEXITCODE = 0
}}
Protect-AgentDirectory '{link}'
""",
    )
    assert result.returncode == 0, result.stdout + result.stderr
    calls = log.read_text(encoding="utf-8-sig").splitlines()
    assert not [c for c in calls if c.startswith("True ")], calls
    assert (target / "keep.txt").exists()
    assert list(tmp_path.glob("UDCS.untrusted-*"))


def test_admin_only_staging_is_accepted(tmp_path):
    result = _ps(tmp_path, f"Assert-TrustedStaging '{_staging(tmp_path)}'")
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("where", ["inside", "above"])
def test_staging_reached_through_a_link_is_refused(tmp_path, where):
    """Get-Acl reads a junction's own permissions, but robocopy copies what it points at."""
    staging = _staging(tmp_path)
    if where == "inside":
        link, target = staging / "linked", tmp_path / "elsewhere"
        target.mkdir()
        checked = staging
    else:
        link, target = tmp_path / "linked", staging.parent
        checked = link / staging.name
    result = _ps(
        tmp_path,
        f"""
New-Item -ItemType Junction -Path '{link}' -Target '{target}' | Out-Null
Assert-TrustedStaging '{checked}'
""",
    )
    assert result.returncode != 0
    assert "is a link" in result.stderr


def test_app_container_entries_do_not_block_an_install(tmp_path):
    """They only narrow what a user's sandboxed apps may do; the user still needs access."""
    staging = _staging(tmp_path)
    _grant(staging, "*S-1-15-2-1:(OI)(CI)(M)")  # ALL APPLICATION PACKAGES
    result = _ps(tmp_path, f"Assert-TrustedStaging '{staging}'")
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize(
    ("victim", "rule"),
    [
        ("site/module.py", f"{USERS}:(M)"),  # replace one file
        ("site", f"{USERS}:(WD)"),  # plant a new file
        ("site", f"{USERS}:(WA)"),  # enough to turn an empty folder into a junction
        (".", f"{USERS}:(OI)(CI)(M)"),  # the default for a new C:\build folder
        ("..", f"{USERS}:(DC)"),  # swap the whole folder from its parent
    ],
)
def test_staging_a_student_can_change_is_refused(tmp_path, victim, rule):
    staging = _staging(tmp_path)
    _grant((staging / victim).resolve(), rule)
    result = _ps(tmp_path, f"Assert-TrustedStaging '{staging}'")
    assert result.returncode != 0
    assert "S-1-5-32-545" in result.stderr


@pytest.mark.parametrize(
    "path",
    [
        r"$env:ProgramFiles",
        r"$env:ProgramFiles\UDCS",
        r"$env:ProgramFiles\UDCSx\Agent",
        r"$env:ProgramFiles\UDCS\..\Other",
        r"C:\UDCS\Agent",
        r"UDCS\Agent",
    ],
)
def test_install_dir_that_mirroring_could_damage_is_refused(tmp_path, path):
    result = _ps(tmp_path, f'Assert-InstallDir "{path}"')
    assert result.returncode != 0
    assert "-InstallDir must be a folder inside" in result.stderr


def test_default_install_dir_is_accepted(tmp_path):
    result = _ps(tmp_path, 'Assert-InstallDir "$env:ProgramFiles\\UDCS\\Agent"')
    assert result.returncode == 0, result.stdout + result.stderr


def test_checks_run_before_the_machine_is_changed():
    text = SCRIPT.read_text(encoding="utf-8")
    first_change = text.index("Stop-Service -Name $ServiceName")
    for call in ("\n    Assert-InstallDir $InstallDir", "\n    Assert-TrustedStaging $Staging"):
        assert 0 <= text.find(call) < first_change, call.strip()


def test_the_copy_never_follows_junctions():
    copy = [
        ln
        for ln in SCRIPT.read_text(encoding="utf-8").splitlines()
        if ln.strip().startswith("robocopy ")
    ]
    assert len(copy) == 1 and " /XJ " in copy[0]


# Runs the script's own top-level statements that call the two checks.
_RUN_THE_CHECKS = r"""
foreach ($node in $ast.EndBlock.Statements) {
    $isFunction = $node -is [Management.Automation.Language.FunctionDefinitionAst]
    if (-not $isFunction -and $node.Extent.Text -match 'Assert-(TrustedStaging|InstallDir)') {
        . ([scriptblock]::Create($node.Extent.Text))
    }
}
"""
_DEFAULT_DIR = r'$InstallDir = "$env:ProgramFiles\UDCS\Agent"'


def test_the_msi_install_has_no_staging_folder_to_check(tmp_path):
    """The MSI runs the script with -InPlace and no -Staging, as SYSTEM, during setup."""
    variables = f"$InPlace = $true; $Staging = ''; {_DEFAULT_DIR}"
    result = _ps(tmp_path, variables + _RUN_THE_CHECKS)
    assert result.returncode == 0, result.stdout + result.stderr


def test_the_script_install_still_checks_its_staging_folder(tmp_path):
    staging = _staging(tmp_path)
    _grant(staging / "run_service.py", f"{USERS}:(W)")
    variables = f"$InPlace = $false; $Staging = '{staging}'; {_DEFAULT_DIR}"
    result = _ps(tmp_path, variables + _RUN_THE_CHECKS)
    assert result.returncode != 0
    assert "S-1-5-32-545" in result.stderr

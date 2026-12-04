"""Build a self-contained UDCS server folder for installation under Program Files.

    uv run python tools/package_server.py STAGING_DIR

Layout produced:
    python/            private copy of the CPython runtime (no venv redirector, no user site)
    site/              udcs-server and its runtime dependencies only
    run_service.py     SCM entry       -> python\\python.exe -I run_service.py <ServiceName>
    run_configure.py   MSI install     -> python\\python.exe -I run_configure.py --server-name ..
    run_remove.py      MSI uninstall   -> python\\python.exe -I run_remove.py [--remove-data]
    run_admin.py       admin commands  -> python\\python.exe -I run_admin.py <udcs-controller args>
    udcs-admin.ps1     the "UDCS admin shell" Start-menu entry
    README-admin.txt   what the admin shell can do

Same approach as tools/package_agent.py (copied, not imported, so the agent's packaging
never changes when the server's does): a LocalSystem or virtual-account service must not
run a python.exe a normal user can replace, so the interpreter is private and admin-only.
`-I` ignores PYTHONPATH and the user site, so each entry script adds `site/` itself.
"""

from __future__ import annotations

import importlib.metadata as md
import shutil
import sys
from pathlib import Path

from packaging.markers import default_environment
from packaging.requirements import Requirement

ROOT = Path(__file__).resolve().parents[1]
SOURCE_PACKAGES = {
    "udcs_server": ROOT / "server" / "src" / "udcs_server",
    "udcs_controller": ROOT / "controller" / "src" / "udcs_controller",
    "udcs_portal": ROOT / "portal" / "src" / "udcs_portal",
    "udcs_console": ROOT / "console" / "src" / "udcs_console",
    "udcs_web_common": ROOT / "web_common" / "src" / "udcs_web_common",
    "udcs_client": ROOT / "client" / "src" / "udcs_client",
    "udcs_shared": ROOT / "shared" / "src" / "udcs_shared",
}
_SKIP_RUNTIME = {
    "Lib/site-packages",
    "Lib/test",
    "Lib/idlelib",
    "Lib/tkinter",
    "Lib/turtledemo",
    "Doc",
    "Tools",
    "tcl",
    "include",
    "libs",
    "Scripts",
}
ENTRY = {
    "run_service.py": "from udcs_server.service import main\nmain()\n",
    "run_configure.py": "import sys\nfrom udcs_server.configure import main\nsys.exit(main())\n",
    "run_remove.py": "import sys\nfrom udcs_server.remove import main\nsys.exit(main())\n",
    "run_admin.py": (
        "import sys\n"
        "if sys.argv[1:2] == ['server']:\n"
        "    from udcs_server.cli import main\n"
        "    sys.exit(main(sys.argv[2:]))\n"
        "from udcs_controller.cli import main\n"
        "sys.exit(main())\n"
    ),
}
_PRELUDE = (
    "import os, site, sys\n"
    "ROOT = os.path.dirname(os.path.abspath(__file__))\n"
    "site.addsitedir(os.path.join(ROOT, 'site'))  # also runs pywin32.pth (DLL search path)\n"
)

ADMIN_SHELL = r"""# UDCS admin shell: PowerShell with the controller's settings loaded.
# Values are loaded into this window only and never printed.
$ErrorActionPreference = 'Stop'
$Program = Split-Path -Parent $MyInvocation.MyCommand.Path
$Data = Join-Path $env:ProgramData 'UDCS\Server'
$EnvFile = Join-Path $Data 'config\controller.env'
foreach ($line in @(Get-Content -LiteralPath $EnvFile)) {
    if ($line -match '^\s*#' -or $line -notmatch '=') { continue }
    $key, $value = $line -split '=', 2
    Set-Item -Path ("Env:" + $key.Trim()) -Value $value
}
function udcs-controller { & (Join-Path $Program 'python\python.exe') -I (Join-Path $Program 'run_admin.py') @args }
function udcs-server { & (Join-Path $Program 'python\python.exe') -I (Join-Path $Program 'run_admin.py') server @args }
Write-Host 'UDCS admin shell. Commands: udcs-controller, udcs-server. See README-admin.txt:'
Write-Host (Join-Path $Program 'README-admin.txt')
"""

ADMIN_README = r"""UDCS admin shell
================

Open "UDCS admin shell" from the Start menu (run it as administrator). It loads the
controller's settings into that window only.

Let lab PCs join (an auto-approving, expiring enrollment key):
    udcs-controller create-enrollment-key --created-by <your admin username> `
        --lab "CS Lab B" --auto-approve --ttl-minutes 1440 --max-uses 50
  Give the printed key to the agent MSI (ENROLLMENT_KEY=...), with
  CONTROLLER_URL=https://<server name>:8443 and CA_BUNDLE=<copy of ca.pem>.
  The server's ca.pem is at C:\ProgramData\UDCS\Server\tls\ca.pem.

Most day-to-day work (nodes, keys, users, jobs, audit) is in the UDCS Console:
    https://<server name>:8444/

New certificate (installer-generated certificates only; valid 2 years):
    udcs-server renew-tls
  Then give every lab PC the new ca.pem.

Create a user through the API (PowerShell), if you prefer that to the console:
    $c = 'https://localhost:8443/api/v1'
    $t = (Invoke-RestMethod -Method Post "$c/auth/login" -ContentType application/json `
          -Body (@{username='<admin>'; password=(Read-Host 'Password')} | ConvertTo-Json)).access_token
    Invoke-RestMethod -Method Post "$c/admin/users" -Headers @{Authorization="Bearer $t"} `
        -ContentType application/json -Body (@{username='ada'; display_name='Ada';
        role='researcher'; password=(Read-Host 'New user password')} | ConvertTo-Json)
"""


def runtime_closure(root: str = "udcs-server") -> set[str]:
    """Every distribution `root` needs at run time, following extras (udcs-shared[http]
    brings httpx) and this platform's markers."""
    env = default_environment()
    seen: set[tuple[str, str]] = set()
    names: set[str] = set()
    todo: list[tuple[str, str]] = [(root, "")]
    while todo:
        name, extra = todo.pop()
        key = name.lower().replace("_", "-")
        if (key, extra) in seen:
            continue
        seen.add((key, extra))
        names.add(key)
        for spec in md.distribution(name).requires or []:
            req = Requirement(spec)
            if req.marker is None or req.marker.evaluate({**env, "extra": extra}):
                todo.append((req.name, ""))
                todo.extend((req.name, e) for e in req.extras)
    return names


def copy_distribution(name: str, site: Path) -> None:
    dist = md.distribution(name)
    for file in dist.files or []:
        rel = str(file).replace("\\", "/")
        if rel.startswith("..") or rel.endswith(".pyc") or "__editable__" in rel:
            continue
        source = Path(dist.locate_file(file))
        if source.is_file():
            target = site / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__)
        return 2
    staging = Path(argv[0]).resolve()
    if staging.exists() and any(staging.iterdir()):
        print(f"{staging} is not empty; choose a new directory")
        return 2
    runtime = Path(sys.base_prefix)
    shutil.copytree(
        runtime,
        staging / "python",
        ignore=lambda d, names: [
            n
            for n in names
            if Path(d, n).relative_to(runtime).as_posix() in _SKIP_RUNTIME or n == "__pycache__"
        ],
    )
    site = staging / "site"
    site.mkdir()
    closure = runtime_closure()
    for name in sorted(closure):
        if not name.startswith("udcs"):  # our own packages come from source, not editables
            copy_distribution(name, site)
    for package, source in SOURCE_PACKAGES.items():
        shutil.copytree(source, site / package, ignore=shutil.ignore_patterns("__pycache__"))
    for filename, body in ENTRY.items():
        (staging / filename).write_text(_PRELUDE + body, encoding="utf-8")
    (staging / "udcs-admin.ps1").write_text(ADMIN_SHELL, encoding="utf-8-sig")
    (staging / "README-admin.txt").write_text(ADMIN_README, encoding="utf-8")
    size = sum(f.stat().st_size for f in staging.rglob("*") if f.is_file()) / 2**20
    print(f"staged {staging} ({size:.0f} MiB); dependencies: {', '.join(sorted(closure))}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

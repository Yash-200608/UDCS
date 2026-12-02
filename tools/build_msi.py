"""Build the UDCS Node Agent MSI for lab PCs.

    uv run python tools/build_msi.py [--version 0.1.0] [--out dist]

Steps:
1. stage the self-contained agent (tools/package_agent.py: private CPython + agent);
2. add the install and uninstall scripts under installer/ (the MSI's SYSTEM custom
   actions run them);
3. compile installer/windows/UDCSAgent.wxs with WiX v5 (a local dotnet tool, see
   .config/dotnet-tools.json) into dist/udcs-agent-<version>-x64.msi, and print its SHA-256.

Needs the .NET SDK (DOTNET env var, or dotnet on PATH, or ~/.dotnet/dotnet.exe) and the
WiX extensions WixToolset.UI.wixext and WixToolset.Util.wixext 5.0.2:
    dotnet tool restore
    dotnet tool run wix extension add -g WixToolset.UI.wixext/5.0.2
    dotnet tool run wix extension add -g WixToolset.Util.wixext/5.0.2

The MSI is unsigned. Sign it with your organisation's code-signing certificate
(signtool sign /fd SHA256 /tr <timestamp url> /td SHA256 ...) before distributing it.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Runs as SYSTEM before any file is replaced or removed (the MSI's StopAgent action). Passed
# Base64-encoded: MSI property formatting eats [..] and {..}, and powershell.exe's command
# line parsing breaks on nested quotes, both measured on real installs.
STOP_SCRIPT = """
$run = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run'
Remove-ItemProperty -Path $run -Name 'UDCSSessionHelper' -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name = 'pythonw.exe'" |
    Where-Object { $_.CommandLine -like '*run_helper.py*' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
$s = Get-Service UDCSAgent -ErrorAction SilentlyContinue
if ($s -and $s.Status -ne 'Stopped') {
    Stop-Service UDCSAgent -Force
    $s.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
}
exit 0
"""


def encoded(script: str) -> str:
    import base64

    return base64.b64encode(script.strip().encode("utf-16-le")).decode("ascii")


WXS = ROOT / "installer" / "windows" / "UDCSAgent.wxs"
SCRIPTS = ("install-agent.ps1", "uninstall-agent.ps1")
WIX_EXTENSIONS = ("WixToolset.UI.wixext", "WixToolset.Util.wixext")


def agent_version() -> str:
    data = tomllib.loads((ROOT / "node_agent" / "pyproject.toml").read_text(encoding="utf-8"))
    return data["project"]["version"]


def msi_version(version: str) -> str:
    """MSI versions are up to four numeric fields, each major.minor < 256, build < 65536."""
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?", version)
    if not match:
        raise SystemExit(f"not an MSI-compatible version: {version!r} (use N.N.N or N.N.N.N)")
    parts = [int(p) for p in match.groups() if p is not None]
    if parts[0] > 255 or parts[1] > 255 or any(p > 65535 for p in parts[2:]):
        raise SystemExit(f"version field out of range for MSI: {version!r}")
    return version


def dotnet() -> str:
    for candidate in (
        os.environ.get("DOTNET"),
        shutil.which("dotnet"),
        str(Path.home() / ".dotnet" / "dotnet.exe"),
    ):
        if candidate and Path(candidate).is_file():
            return candidate
    raise SystemExit("dotnet not found: install the .NET SDK or set DOTNET")


def run(cmd: list[str], **kw) -> None:
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True, **kw)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", default=agent_version())
    parser.add_argument("--out", type=Path, default=ROOT / "dist")
    parser.add_argument("--work", type=Path, default=ROOT / "build" / "msi")
    args = parser.parse_args()
    version = msi_version(args.version)

    payload = args.work / "payload"
    if args.work.exists():
        shutil.rmtree(args.work)
    args.work.mkdir(parents=True)
    run([sys.executable, str(ROOT / "tools" / "package_agent.py"), str(payload)])
    if not (payload / "run_service.py").is_file():
        raise SystemExit("package_agent.py produced no agent")
    scripts = payload / "installer"
    scripts.mkdir()
    for name in SCRIPTS:
        shutil.copy2(ROOT / "infrastructure" / "windows" / name, scripts / name)
    for cache in payload.rglob("__pycache__"):
        shutil.rmtree(cache)

    args.out.mkdir(parents=True, exist_ok=True)
    msi = args.out / f"udcs-agent-{version}-x64.msi"
    env = dict(os.environ, DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_NOLOGO="1")
    exe = dotnet()
    run([exe, "tool", "restore"], cwd=ROOT, env=env, stdout=subprocess.DEVNULL)
    cmd = [exe, "tool", "run", "wix", "build", str(WXS), "-arch", "x64"]
    for ext in WIX_EXTENSIONS:
        cmd += ["-ext", ext]
    cmd += ["-d", f"Version={version}", "-d", f"Payload={payload}"]
    cmd += ["-d", f"StopEncoded={encoded(STOP_SCRIPT)}", "-o", str(msi)]
    run(cmd, cwd=ROOT, env=env)

    digest = hashlib.sha256(msi.read_bytes()).hexdigest()
    files = sum(1 for p in payload.rglob("*") if p.is_file())
    print(f"built {msi} ({msi.stat().st_size / 2**20:.1f} MiB, {files} files)")
    print(f"sha256 {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

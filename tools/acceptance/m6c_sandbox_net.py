"""Helper for tools/acceptance/m6c_network_experiments.ps1 (M6c experiments).

Run with the repo venv's Python and -I:
    python -I m6c_sandbox_net.py run --work DIR --profile NAME --caps private,internet \
        --plan plan.json
    python -I m6c_sandbox_net.py sid --profile NAME
    python -I m6c_sandbox_net.py complement --ip 192.0.2.1
    python -I m6c_sandbox_net.py delete --profile NAME

`run` starts an LPAC AppContainer (the production sandbox: runtime capability plus
registryRead) with the chosen network capabilities, runs the plan's operations inside it
and writes JSON with the WSA error code of each operation. It creates no firewall rule and
no loopback exemption. The capability names are a fixed whitelist for experiments only; the
product's GANG_CAPABILITIES never contains internetClient*.

Plan: {"ops": [{"op": "connect"|"listen"|"listen_connect"|"dns", "role": str, "host": str,
"port": int}]}. Results carry the role, never the address.
"""

from __future__ import annotations

import argparse
import json
import socket
import sys
from pathlib import Path

CAPS = {
    "private": "privateNetworkClientServer",
    "internet": "internetClient",
    "internet-server": "internetClientServer",
}

# Runs inside the container (python -I -S -c ...): standard library only.
PROBE = r"""
import json, socket, sys
plan = json.load(open(sys.argv[1], encoding='utf-8'))
def code(exc):
    return int(getattr(exc, 'winerror', None) or exc.errno or 0)
out = []
for op in plan['ops']:
    item = {'op': op['op'], 'role': op.get('role', ''), 'ok': False, 'code': 0, 'timeout': False}
    try:
        if op['op'] == 'connect':
            socket.create_connection((op['host'], int(op['port'])), timeout=3.0).close()
        elif op['op'] == 'listen':
            s = socket.socket(socket.AF_INET6 if ':' in op['host'] else socket.AF_INET)
            s.bind((op['host'], 0)); s.listen(1); s.close()
        elif op['op'] == 'listen_connect':
            s = socket.socket(socket.AF_INET6 if ':' in op['host'] else socket.AF_INET)
            s.bind((op['host'], 0)); s.listen(1)
            socket.create_connection(s.getsockname()[:2], timeout=3.0).close()
            s.close()
        elif op['op'] == 'dns':
            socket.getaddrinfo(op.get('host') or 'example.com', 443)
        item['ok'] = True
    except OSError as exc:
        item['code'] = code(exc)
        item['timeout'] = isinstance(exc, TimeoutError)
    out.append(item)
json.dump(out, open(sys.argv[2], 'w', encoding='utf-8'))
"""


def cmd_run(args: argparse.Namespace) -> int:
    from udcs_agent.winplat import appcontainer as ac
    from udcs_agent.winplat.jobs import JobObject
    from udcs_agent.workloads.isolation import AppContainerIsolation

    work = Path(args.work)
    work.mkdir(parents=True, exist_ok=True)
    (work / "tmp").mkdir(exist_ok=True)
    plan = Path(args.plan).resolve()
    result = work / "result.json"
    result.unlink(missing_ok=True)
    probe = work / "probe.py"
    probe.write_text(PROBE, encoding="utf-8")
    names = [c for c in args.caps.split(",") if c and c != "none"]
    unknown = [n for n in names if n not in CAPS]
    if unknown:
        print(json.dumps({"error": "unknown capability"}))
        return 2
    isolation = AppContainerIsolation(work)
    runtime = isolation.ensure_runtime()
    package = ac.ensure_profile(args.profile)
    user = ac.current_user_sid()
    granted = (work, plan.parent)
    for path in granted:
        ac.grant(path, package, ac.MODIFY)
        ac.grant(path, user, ac.MODIFY)
    sandbox = ac.SandboxSpec(
        package,
        (
            runtime,
            ac.capability_sid(ac.REGISTRY_READ_CAPABILITY),
            *(ac.capability_sid(CAPS[n]) for n in names),
        ),
        lpac=True,
    )
    job = JobObject()
    try:
        ac.set_ui_restrictions(job)
        process = ac.launch_in_appcontainer(
            [
                isolation.python,
                "-I",
                "-S",
                "-B",
                str(probe),
                str(plan),
                str(result),
            ],
            job,
            sandbox,
            cwd=work,
            env={"SystemRoot": __import__("os").environ.get("SystemRoot", r"C:\Windows")},
            desktop=ac.workload_desktop(runtime),
        )
        exit_code = process.wait(60)
        process.close()
    finally:
        job.close()
        for path in granted:  # the ACEs this run added: never left behind
            for sid in (package, user):
                try:
                    ac.revoke(path, sid)
                except OSError:
                    print(json.dumps({"error": "ace_cleanup_failed"}), file=sys.stderr)
    ops = json.loads(result.read_text(encoding="utf-8")) if result.exists() else []
    print(json.dumps({"exit_code": exit_code, "caps": names, "ops": ops}))
    return 0 if ops else 1


def cmd_sid(args: argparse.Namespace) -> int:
    from udcs_agent.winplat import appcontainer as ac

    ac.ensure_profile(args.profile)
    print(ac.derive_package_sid(args.profile))
    return 0


def cmd_delete(args: argparse.Namespace) -> int:
    from udcs_agent.winplat import appcontainer as ac

    ac.delete_profile(args.profile)
    return 0


def cmd_complement(args: argparse.Namespace) -> int:
    from udcs_agent.winplat.firewall import complement_ranges

    print(json.dumps(complement_ranges([args.ip])))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    run = sub.add_parser("run")
    run.add_argument("--work", required=True)
    run.add_argument("--profile", required=True)
    run.add_argument("--caps", default="none")
    run.add_argument("--plan", required=True)
    run.set_defaults(func=cmd_run)
    for name, func in (("sid", cmd_sid), ("delete", cmd_delete)):
        p = sub.add_parser(name)
        p.add_argument("--profile", required=True)
        p.set_defaults(func=func)
    comp = sub.add_parser("complement")
    comp.add_argument("--ip", required=True)
    comp.set_defaults(func=cmd_complement)
    args = parser.parse_args(argv)
    if sys.platform != "win32":
        print(json.dumps({"error": "Windows only"}))
        return 2
    socket.setdefaulttimeout(None)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

"""Run the DDP example locally as 1 rank and as N ranks, outside UDCS and outside any sandbox.

    <python with torch> run_local.py [--ranks 2] [--steps 200] [--port 29541]

Each rank gets its own working directory, as on UDCS. All ranks here share one PC and one
GPU, so this checks that the DDP path works (ranks stay in sync and the CPU all-reduce hook
runs). It does NOT measure multi-machine speedup: that needs ranks on separate PCs.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def run(ranks: int, steps: int, port: int) -> list[dict]:
    root = Path(tempfile.mkdtemp(prefix="udcs-ddp-"))
    try:
        procs = []
        for rank in range(ranks):
            work = root / f"rank{rank}"
            shutil.copytree(HERE / "src", work / "src")
            (work / "config.json").write_text(json.dumps({"steps": steps}), encoding="utf-8")
            env = dict(os.environ, PYTHONWARNINGS="ignore")
            if ranks > 1:
                env.update(
                    RANK=str(rank),
                    WORLD_SIZE=str(ranks),
                    LOCAL_RANK="0",
                    MASTER_ADDR="127.0.0.1",
                    MASTER_PORT=str(port),
                )
            procs.append(
                subprocess.Popen(
                    [sys.executable, "-W", "ignore", "src/train.py"],
                    cwd=work,
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    text=True,
                )
            )
        codes = [p.wait(600) for p in procs]
        if any(codes):
            errors = [p.stderr.read()[-800:] for p in procs]
            raise SystemExit(f"rank exit codes {codes}\n" + "\n---\n".join(errors))
        return [
            json.loads((root / f"rank{r}" / "out" / f"metrics-rank{r}.json").read_text())
            for r in range(ranks)
        ]
    finally:
        shutil.rmtree(root, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ranks", type=int, default=2)
    parser.add_argument("--steps", type=int, default=200)
    parser.add_argument("--port", type=int, default=29541)
    args = parser.parse_args()
    single = run(1, args.steps, args.port)
    multi = run(args.ranks, args.steps, args.port)
    checksums = {round(m["weight_checksum"], 6) for m in multi}
    report = {
        "scope": "one PC, one GPU shared by all ranks, loopback; not a multi-machine speedup",
        "single": {
            k: single[0][k]
            for k in ("device", "seconds", "samples_per_second_this_rank", "final_loss")
        },
        "ranks": args.ranks,
        "per_rank": [
            {k: m[k] for k in ("rank", "seconds", "samples_per_second_this_rank", "final_loss")}
            for m in multi
        ],
        "ranks_in_sync": len(checksums) == 1,
        "total_samples_per_second": round(sum(m["samples_per_second_this_rank"] for m in multi), 1),
        "checkpoint_written_by_rank0": multi[0]["checkpoint_written"],
    }
    print(json.dumps(report, indent=2))
    return 0 if report["ranks_in_sync"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

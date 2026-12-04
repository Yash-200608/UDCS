"""UDCS DDP example: one rank of a gang job (ADR 0005, M6d).

UDCS starts one copy of this script per rank and sets RANK, WORLD_SIZE, MASTER_ADDR and
MASTER_PORT. Without them it runs as a single process, so the same file works for a quick
local test.

Two Windows facts (measured on the acceptance PC, ADR 0005 "Measured on this PC") shape it:
- Only the Gloo backend exists on Windows, and Gloo collectives on CUDA tensors crash the
  process. DDP therefore uses a communication hook that all-reduces each gradient bucket
  on the CPU and copies it back. Without the hook, DDP on a CUDA model crashes.
- Host-name lookup is not reliable here, so the rendezvous uses an explicit
  tcp://<address>:<port>.

Results go to out/metrics-rank<r>.json. Rank 0 checkpoints the model to
state/checkpoint.bin (UDCS restores it if the gang is requeued; it must stay under 1 MiB).
"""

from __future__ import annotations

import io
import json
import os
import time
from pathlib import Path

import torch
import torch.distributed as dist
from torch.nn.parallel import DistributedDataParallel

CHECKPOINT = Path("state") / "checkpoint.bin"
CHECKPOINT_LIMIT = 1 * 2**20


def cpu_allreduce_hook(state, bucket):
    """Average a gradient bucket over the ranks on the CPU (Gloo cannot use CUDA here)."""
    grads = bucket.buffer()
    on_cpu = grads.to("cpu")
    on_cpu.div_(dist.get_world_size())
    future = dist.all_reduce(on_cpu, async_op=True).get_future()
    return future.then(lambda f: f.value()[0].to(grads.device))


def load_config() -> dict:
    path = Path("config.json")
    config = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    return {
        "steps": int(config.get("steps", 200)),
        "batch": int(config.get("batch", 256)),
        "width": int(config.get("width", 512)),
        "seed": int(config.get("seed", 0)),
        "checkpoint_every": int(config.get("checkpoint_every", 50)),
    }


def build_model(width: int) -> torch.nn.Module:
    return torch.nn.Sequential(
        torch.nn.Linear(128, width), torch.nn.ReLU(), torch.nn.Linear(width, 10)
    )


def save_checkpoint(model: torch.nn.Module, step: int) -> bool:
    buffer = io.BytesIO()
    torch.save({"step": step, "model": model.state_dict()}, buffer)
    data = buffer.getvalue()
    if len(data) > CHECKPOINT_LIMIT:
        return False  # too large for UDCS's checkpoint store: run without one
    CHECKPOINT.parent.mkdir(exist_ok=True)
    tmp = CHECKPOINT.with_suffix(".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, CHECKPOINT)
    return True


def main() -> int:
    config = load_config()
    world = int(os.environ.get("WORLD_SIZE", "1"))
    rank = int(os.environ.get("RANK", "0"))
    distributed = world > 1
    if distributed:
        address = os.environ["MASTER_ADDR"]
        port = int(os.environ["MASTER_PORT"])
        dist.init_process_group(
            "gloo", init_method=f"tcp://{address}:{port}", rank=rank, world_size=world
        )

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    torch.manual_seed(config["seed"])  # identical initial weights on every rank
    model = build_model(config["width"]).to(device)

    start_step = 0
    if CHECKPOINT.exists():
        saved = torch.load(CHECKPOINT, map_location=device, weights_only=True)
        model.load_state_dict(saved["model"])
        start_step = int(saved["step"])

    net = model
    if distributed:
        net = DistributedDataParallel(model, device_ids=[0] if device.type == "cuda" else None)
        if device.type == "cuda":
            net.register_comm_hook(None, cpu_allreduce_hook)

    optimizer = torch.optim.SGD(net.parameters(), lr=0.05)
    target = torch.Generator(device="cpu").manual_seed(config["seed"] + 1000)
    true_weights = torch.randn(128, 10, generator=target).to(device)
    data = torch.Generator(device="cpu").manual_seed(config["seed"] + 1 + rank)

    if device.type == "cuda":
        torch.cuda.synchronize()
    started = time.perf_counter()
    loss_value = float("nan")
    checkpointed = False
    for step in range(start_step, config["steps"]):
        x = torch.randn(config["batch"], 128, generator=data).to(device)
        y = x @ true_weights
        loss = torch.nn.functional.mse_loss(net(x), y)
        optimizer.zero_grad(set_to_none=True)
        loss.backward()
        optimizer.step()
        loss_value = float(loss.detach())
        if rank == 0 and (step + 1) % config["checkpoint_every"] == 0:
            checkpointed = save_checkpoint(model, step + 1) or checkpointed
    if device.type == "cuda":
        torch.cuda.synchronize()
    seconds = time.perf_counter() - started

    steps_run = config["steps"] - start_step
    checksum = float(sum(p.detach().double().sum().item() for p in model.parameters()))
    metrics = {
        "rank": rank,
        "world_size": world,
        "device": torch.cuda.get_device_name(0) if device.type == "cuda" else "cpu",
        "torch": torch.__version__,
        "resumed_from_step": start_step,
        "steps": steps_run,
        "batch_per_rank": config["batch"],
        "seconds": round(seconds, 4),
        "samples_per_second_this_rank": round(steps_run * config["batch"] / seconds, 1)
        if seconds > 0
        else None,
        "final_loss": loss_value,
        "weight_checksum": checksum,
        "checkpoint_written": checkpointed,
    }
    out = Path("out")
    out.mkdir(exist_ok=True)
    (out / f"metrics-rank{rank}.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(json.dumps(metrics))
    if distributed:
        dist.barrier()
        dist.destroy_process_group()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

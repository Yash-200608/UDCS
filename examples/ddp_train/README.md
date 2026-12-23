# DDP example (ADR 0005, M6d)

`src/train.py` is one rank of a PyTorch DistributedDataParallel job. UDCS runs it as a **gang**: every rank starts at the same time, each on a different PC.

- **Rendezvous:** UDCS sets `RANK`, `WORLD_SIZE`, `MASTER_ADDR` and `MASTER_PORT`. Without them the script runs as a single process.
- **Data:** synthetic, so the example needs no dataset.
- **Results:** `out/metrics-rank<r>.json`.
- **Checkpoints:** rank 0 writes `state/checkpoint.bin`, about 0.3 MB (the limit is 1 MiB). UDCS restores it if the gang is requeued.

## Windows requirements (measured, ADR 0005)

- **Backend:** only Gloo exists on Windows; NCCL is not available.
- **CUDA tensors:** Gloo collectives on them crash the process. On a GPU the script therefore registers `cpu_allreduce_hook`. Each gradient bucket is copied to the CPU, all-reduced with Gloo, and copied back. **Your own DDP code on UDCS for Windows needs the same hook.**
- **Rendezvous address:** an explicit `tcp://<address>:<port>`, because host-name lookup is unreliable on these PCs.

## Run it

**Locally**, outside UDCS, using any Python with torch:

```powershell
python examples\ddp_train\run_local.py --ranks 2 --steps 200
```

**On UDCS:**

1. An administrator publishes and approves the PyTorch environment:
   - `udcs env push <site-packages> ...`
   - then `/admin/packages/{digest}/approve`.
2. Run:

   ```powershell
   cd examples\ddp_train
   udcs env use <pytorch environment>
   udcs submit --gang 2
   ```

**Prerequisites for gangs that run user code:** user code must be enabled, `GANG_NETWORK_ENABLED` must be on, and the nodes must be eligible for gang networking. None of these are true yet (see `docs/design/m6c-gang-network.md`, Gating).

## Measured locally (2026-12-01)

Setup: this PC (RTX 3060), torch 2.14.1+cu126, 200 steps with a batch of 256, loopback. Both ranks shared the one GPU, so this checks function, not multi-PC speedup.

| Run | Seconds | Samples/s |
|---|---|---|
| 1 rank | 0.45 | 114,948 |
| 2 ranks, per rank | 0.83 | about 62,000 each |
| 2 ranks, total | — | 124,194 (+8%) |

- **Ranks in sync:** yes, identical final weights.
- **Rank 0 checkpoint:** written. A rerun resumed from step 100.

Each 2-rank step took about 1.85 times longer than a single-rank step. The two ranks shared one GPU, and every step also paid for the CPU copy of the gradients. Whether DDP across separate PCs beats one GPU depends on the model size and the network. A second machine is needed to measure that, which is the roadmap's acceptance test.

# ADR 0005: Parallel jobs (task arrays) and distributed training (gangs)

- **Status:** **accepted (founder, 2026-11-29); not implemented.** Founder decisions: build distributed training (DDP) in M6 now, not later. Give DDP jobs network access per job, to their peers only. Deliver PyTorch as an approved environment.
- **Roadmap:** M6 in `docs/architecture/README.md`: task-parallel jobs and PyTorch DDP on homogeneous node subsets. The acceptance test is a measured speedup or a measured reason there is none.
- **Builds on:** the job queue (pull model, leases, `attempt` fencing), [ADR 0001](0001-workload-isolation.md) (AppContainer), [ADR 0003](0003-package-execution.md) (package execution, approved environments, three user-code switches).
- **Depends on, for real use:** user code being enabled (D-5 / [ADR 0004](0004-workload-token-identity.md), ADR 0001 gate 2). DDP runs researcher code, so it is a package job. Until those gates pass, DDP runs only where tests turn the switches on, exactly like package execution today.

## Context

Verified facts that shape the design:

1. **The scheduler is pull-based.** A node asks for work in `POST /agent/jobs/sync`. `_assign` claims queued rows one at a time with `FOR UPDATE SKIP LOCKED` and an atomic `UPDATE ... WHERE state='queued'`. A job assigned to a node that does not report it in the next sync is requeued ("node no longer has this job").
2. **Nodes accept no inbound connections.** The agent never listens (budget B6: 0 listening endpoints). The AppContainer gets no network capability (`workloads/isolation.py`).
3. **PyTorch distributed on Windows is a prototype and supports only Gloo; NCCL is not available** ([PyTorch docs](https://pytorch.org/docs/stable/distributed)).
4. **There is no parent/child or multi-task job concept** in the code today.

## Decision

### 1. One group table, two modes

A **job group** is a parent record. Its **tasks** are ordinary `jobs` rows with `group_id` and `task_index`. Each task keeps everything a job already has: leases, `attempt` fencing, retries, checkpoints, outputs and verification.

| | `array` (M6a) | `gang` (M6b, DDP) |
|---|---|---|
| Tasks | 1–1000 independent tasks | 2–16 ranks that must run at the same time |
| Placement | each task on its own, by the existing `_assign` | all ranks at once, each on a different node, or none |
| A reclaimed PC | that task is requeued; the others continue | the whole gang stops and is requeued from its last checkpoint |
| Network | none | the job's peers only (section 3) |
| Workload | catalog or package | package (PyTorch environment) |

### 2. Gang placement in a pull model

A gang cannot be assigned one row at a time: rank 0 could start while no other node is free, and it would hold a GPU waiting forever. Placement is all-or-nothing:

1. **Offer.** A node that could run a rank records a short-lived offer for the gang (`gang_offers`: group, node, expiry about two sync intervals). It does not claim anything yet.
2. **Form.** When there are offers from N distinct eligible nodes, the controller claims all N rank rows in one transaction. Each rank is assigned to one offering node, the gang gets a new `gang_attempt` (a fencing token for the whole gang), and the rendezvous is fixed: rank 0's address and port, world size, and each rank's port.
3. **Deliver.** A node receives its rank on its next sync. A rank that is claimed but not yet delivered is marked `delivered=false`, so the "node no longer has this job" requeue does not fire before the node has seen it. If a rank is not delivered within the formation timeout, the whole gang is released back to the queue. A release does not count as a failure.
4. **Run and abort.** Any rank that fails, is evicted or loses its lease stops the gang. The controller cancels the other ranks and requeues the gang with a higher `gang_attempt`. Reports carrying an older `gang_attempt` are stale. Gang requeues are capped, as job requeues are today.

**Homogeneity.** Ranks go only to nodes with the same GPU model, because DDP runs at the speed of the slowest rank. v1 compares the GPU name in the inventory.

**Fairness.** A gang holds N nodes, so it can starve array tasks and single jobs. v1 counts each gang as N running jobs in the scheduler's existing per-owner fair-share count.

### 3. Network access: per job, peers only

Only while a gang rank runs:

- The controller gives each rank a port from a configured range (`UDCS_GANG_PORT_RANGE`, default 29500–29599), unique on that node among its running gangs.
- The agent adds one Windows Firewall rule for the rank. It allows inbound TCP only from the gang's peer IP addresses, only for that rank's AppContainer package SID, and has a name derived from the job id. The agent removes it when the rank ends, and at startup it removes leftover rules with the UDCS prefix.
- The rank's AppContainer gets the `privateNetworkClientServer` capability, for that job only. Every other workload keeps no network capability.
- The agent process itself still listens on nothing, so B6 holds for the service. B6 must be restated to say that a gang workload's own sockets are counted in its job, not in the service.

**Uncertainty, to measure first:** PyTorch forum reports, not official documentation, say `MASTER_PORT` serves only the rendezvous and that Gloo then opens its own ephemeral listening socket for each peer ([1](https://discuss.pytorch.org/t/connection-refused-with-gloo-process-group-initialization/144857), [2](https://discuss.pytorch.org/t/connect-127-0-1-1-a-port-connection-refused/100802)). The rule is therefore scoped by package SID and peer addresses on any local port, not by port. This must be confirmed by measurement on Windows. If Gloo's ports can be pinned, the rule is narrowed to the assigned range.

**Address of each node.** v1 uses the address the controller saw on the node's sync connection, with the trusted-proxy handling M5 added. A NAT between nodes breaks this, and such nodes are not eligible for gangs; that is acceptable on one campus network.

### 4. PyTorch as an approved environment

DDP packages name a PyTorch environment (CUDA build for Windows) from the existing approved-environment list. Only nodes that have staged it are eligible. Nothing is added to the agent install.

## As built: M6b (2026-12-01)

Where the implementation refines section 2:

- **Lock order:** group row first, then its job rows, then `gang_offers`. Several groups are locked in ascending id order. Paths that already hold job locks take a group only with `SKIP LOCKED`, so they never wait while holding a job lock. M6a locked job then group, which could deadlock on PostgreSQL. `gangs.py` documents the rule. Correctness on PostgreSQL is **reasoned, not tested**: there is no PostgreSQL run yet.
- **Delivered** means the node has reported the rank, not merely that the controller sent it. Undelivered ranks are re-sent on every sync, so a lost response does not requeue the gang.
- **One offer per node.** A standing offer reserves one slot and the rank's memory, but only when enough recently seen active nodes exist to hold the gang.
- **Rank 0** is the node whose sync completes the gang. A node's address comes from its offer: the controller-observed client IP, trusted-proxy aware. A node whose address is not an IP never offers. Ports are the lowest free port in `gang_port_range` on that node.
- **Aborts:**
  - An infrastructure failure, eviction, lost rank, expired lease or unfit node requeues every rank, counted against `gang_max_requeues` (default 5).
  - A workload failure fails the group.
  - Cancelling one rank cancels the gang.
  - A report with a mismatched `gang_attempt` is stale.
- **Fairness:**
  - Candidates come from up to 32 owners, at most 16 each, each through its own `SKIP LOCKED` query, interleaved by a heap. Priority still comes first.
  - A single owner's large array no longer hides other users' jobs (tested).
  - The per-owner query's cost with hundreds of thousands of queued rows is **not measured**.
- **Settings:** `gang_offer_seconds` (30), `gang_formation_timeout_seconds` (60), `gang_max_requeues` (5), `gang_port_range` ("29500-29599"), and `gang_allow_catalog` (False; test and demo only).
- **Open risks:**
  1. The best eligible gang that can never form makes every node offer for it, so other gangs wait behind it. Ordinary jobs still use spare slots. Backfill is not built.
  2. A rank its node keeps waiting or paused blocks its peers until the runtime limit.
  3. On one PC, a running rank can make the other agent refuse work until the formation timeout releases the gang.

## Measured on this PC (2026-12-01, torch 2.14.1+cu126, Python 3.12, RTX 3060, two ranks over loopback, not in a sandbox)

- **NCCL is not available; Gloo is.** `dist.is_nccl_available()` is False.
- **Gloo collectives on CUDA tensors crash the process** with an access violation (`0xC0000005`). This happens even with a single rank (`world_size=1`). CUDA alone works, and Gloo on CPU tensors works. Plain `DistributedDataParallel` on a CUDA model therefore crashes both ranks.
- **Workaround, measured:** a DDP communication hook that copies each gradient bucket to the CPU, all-reduces it with Gloo and copies it back. With it, 2 ranks ran 20 steps of a small MLP and ended with identical weights (sums equal to 6 decimal places). UDCS's DDP example and guide must use this hook. Its extra cost (a device-to-host copy per bucket) has not been measured at scale.
- **Ports:** rank 0 listened on `MASTER_PORT` (the store) plus one ephemeral port. Rank 1 listened on one ephemeral port. This matches the forum reports and confirms that the firewall rule must not be scoped to `MASTER_PORT` alone.
- **Address resolution:** with no explicit address, c10d first tried the machine's host name and failed (WinSock 10049) before falling back. UDCS must pass explicit addresses (`init_method=tcp://<addr>:<port>`) and not depend on host-name resolution.

## Consequences and risks

- **Security:** this is the first time a UDCS workload may accept connections. The exposure is bounded: one job, its peer addresses only, removed afterwards, and the code is still inside an AppContainer and a Job Object. The exposure audit must cover a node with a running gang.
- **One-PC testing has a gap:** AppContainers cannot use loopback by default. Two agent instances on one PC therefore need a loopback exemption for the test, which the real multi-PC path does not use. The real path is not measured until a second machine exists. Results from one PC must say so.
- **Speedup is not promised.** Gloo over campus Ethernet may make DDP slower than one node for many models. The M6 acceptance test records the measured speedup, or the measured reason there is none.
- **Idle cost:** nodes that offer for a gang that never forms only lose an offer; nothing is claimed. Claimed but undelivered ranks hold a slot for at most the formation timeout.

## Phases

1. **M6a, arrays:** `job_groups` and the `jobs` columns (migration 0009), `POST /job-groups`, group status, group cancel, `udcs submit --tasks N`, per-task fetch.
2. **M6b, gangs:** offers, formation, delivery flag, rendezvous in the assignment, gang abort and requeue, `gang_attempt` fencing.
3. **M6c, network:** port assignment, the agent's firewall rule and capability, cleanup at startup, the exposure audit for a gang.
4. **M6d, DDP:** the PyTorch environment, an example DDP package with rank-0 checkpointing, and the speedup measurement.

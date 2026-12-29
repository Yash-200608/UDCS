# UDCS: University Distributed Compute System

UDCS turns a university's lab PCs into one shared pool of CPU and GPU capacity for students and researchers. A small background service on each lab PC lends the machine's idle capacity to the pool. **The person sitting at the PC always comes first:** the service backs off, pauses or evicts its work as soon as local use needs the machine.

- **Researchers:** submit jobs from a command-line client, then follow them and download verified results.
- **IT:** install the agent with an MSI and run a controller.
- **Administrators:** decide which PCs may run what.

> **Status:** a working system on one PC, not a production release. [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md) is the authoritative record of what is built, what is tested and what is still open. The [Status](#status) section below summarises it.

---

## Contents

- [How it works](#how-it-works)
- [Status](#status)
- [Repository layout](#repository-layout)
- [Workflows](#workflows)
  - [1. Set up a controller](#1-set-up-a-controller-it)
  - [2. Install the agent on lab PCs](#2-install-the-agent-on-lab-pcs-it)
  - [3. Approve nodes and manage eligibility](#3-approve-nodes-and-manage-eligibility-administrators)
  - [4. Run jobs](#4-run-jobs-researchers)
  - [5. Parallel jobs: arrays and gangs](#5-parallel-jobs-arrays-and-gangs)
- [Security model](#security-model)
- [Development](#development)
- [Documentation map](#documentation-map)
- [Known limitations](#known-limitations)

---

## How it works

```
  Researcher                     Controller (FastAPI, HTTPS)               Lab PCs (Windows)
  ----------                     ---------------------------               -----------------
  udcs CLI  ── submit ─────────►  auth · projects · packages               UDCS Node Agent (service)
  (or web portal, early)          scheduler (pull model, leases,  ◄─sync──  governor: student first
                                  fencing, fair share)            ── work ─► workloads in AppContainer
            ◄─ verified results ─ blob store (CAS) · audit log               + Job Object, checkpoints
                                  PostgreSQL (SQLite in dev)
```

- **The controller** is a FastAPI service with an HTTPS API. It manages users, enrolled nodes, packages and datasets, the job queue and the scheduler, and keeps an audit log. It runs on PostgreSQL in production and SQLite in development.
- **The node agent** runs on each lab PC as a LocalSystem Windows service. It opens **no listening ports** and only ever connects out to the controller over HTTPS.
  - Its **governor** watches local use and pressure (CPU, memory, disk, GPU, and whether someone is present) and decides how much the PC may lend.
  - It **pulls** work the governor allows. The controller never pushes work past local protection.
  - Each workload runs in an **AppContainer** sandbox inside a **Job Object**, with checkpoints so it can move to another PC.
- **The scheduler** is pull-based:
  - **Leases and requeue:** a node that stops reporting loses its job, which is requeued.
  - **Fencing:** an `attempt` counter rejects stale reports.
  - **Fair share:** candidates are interleaved across owners.
  - **Eligibility:** jobs are matched to suitable PCs, for example GPU work only to GPU nodes, and user code only to approved nodes.
- **Results** come back as files in a content-addressed store. The client re-verifies every hash before writing anything to disk.

More detail: [architecture overview](docs/architecture/README.md) · [execution pipeline](docs/architecture/execution-pipeline.md) · [node operating model](docs/architecture/node-operating-model.md).

---

## Status

Status words: **verified fact**, **implemented**, **tested**, **future possibility**. Everything below was tested on **one Windows 11 PC** unless stated otherwise. No lab image or second machine has been tested yet.

| Area | State |
|---|---|
| **M1: foundation** (controller, auth, enrollment over TLS, hardware inventory, heartbeats) | Met |
| **M1.5: background service and local protection** | Implemented and tested. The service install on the acceptance PC is measured: 41–56 MiB RAM, 0 listening ports. **Formal acceptance is still open:** pass 2, the reboot gate and the long-uptime check. |
| **M2a: distributed execution** (controller → scheduler → agent → Job Object → verified result, with recovery) | Implemented and tested with two agent instances on one PC |
| **M2b: workload isolation** (AppContainer + Job Object) | Implemented and tested, including as SYSTEM in session 0 |
| **Packaging and the `udcs` researcher client** | Implemented, tested and security-reviewed |
| **Running researchers' own code (packages)** | Implemented end to end, **switched off by default** (three switches). Blocked for real use on decision D-5 (workload token identity) and a review of a real lab image (ADR 0001 gate 2). |
| **M5: web portal and console** | Early. Sign-in, sessions and app shells, on a strong security base; the pages are mostly placeholders. Use the CLI for real work. |
| **M6a: task arrays** (one submission, N independent tasks) | Implemented and tested |
| **M6b: gang scheduling** (N ranks start together, or not at all) | Implemented and tested on SQLite. PostgreSQL locking is designed but not proven. |
| **M6c: per-job, peers-only network access for distributed training** | Implemented and security-audited twice. Experiments show the firewall rules bind to UDCS sandboxes. **Switched off** (`GANG_NETWORK_ENABLED = False`). |
| **M6d: PyTorch DDP example** | Works locally: 2 ranks stay in sync, with checkpoint and resume. A speedup across several PCs **needs a second machine** and has not been measured. |
| **M7 (part): Windows MSI installer** | Implemented. Install, uninstall and reinstall checked on one PC: **PASS**. Not yet tested: enrollment through the MSI, MSI-to-MSI upgrade, a domain-joined image, code signing. |

---

## Repository layout

| Path | Package | What it is |
|---|---|---|
| `shared/` | `udcs-shared` | Wire contracts (Pydantic) shared by every component |
| `controller/` | `udcs-controller` | FastAPI control plane: auth, nodes, packages, jobs, scheduler, audit. Alembic migrations. |
| `node_agent/` | `udcs-agent` | Windows node agent: service, governor, discovery, sandbox, job sync, gang network |
| `client/` | `udcs` | Researcher command-line client |
| `web_common/`, `portal/`, `console/` | `udcs-web-common`, `udcs-portal`, `udcs-console` | Web front ends: portal for researchers, console for administrators (early) |
| `installer/windows/` | — | WiX 5 source for the agent MSI |
| `infrastructure/windows/` | — | `install-agent.ps1` / `uninstall-agent.ps1`, used by the MSI and for script installs |
| `examples/ddp_train/` | — | PyTorch DDP example, run as a gang |
| `tools/` | — | Build the MSI (`build_msi.py`), stage the agent (`package_agent.py`), the OpenAPI snapshot, acceptance scripts |
| `tests/e2e/` | — | Real TLS controller plus real agents on real hardware |
| `docs/` | — | Architecture, ADRs, guides, API, security, acceptance evidence (see the [documentation map](#documentation-map)) |

---

## Workflows

### 1. Set up a controller (IT)

The controller is a Python service. For production, use PostgreSQL and a TLS certificate from a CA the lab PCs trust. Give it a **stable DNS name**, such as `udcs.campus.edu`: lab PCs may change IP address at every boot, but they must always be able to find the controller.

```powershell
uv sync
```
```powershell
$env:UDCS_DATABASE_URL = "postgresql+psycopg://udcs:<password>@dbhost/udcs"   # sqlite:///./var/udcs.db for a trial
```
```powershell
uv run udcs-controller migrate
```
```powershell
uv run udcs-controller create-admin --username itadmin
```
```powershell
uv run udcs-controller serve --host 0.0.0.0 --port 8443 --ssl-certfile server.pem --ssl-keyfile server.key
```

- **Passwords:** `create-admin` reads the password from a hidden prompt.
- **TLS:** `serve` refuses plain HTTP on any address other than localhost. `--insecure-allow-plaintext` overrides that, but don't use it outside a closed test network.
- **Settings:** environment variables named `UDCS_*`. See [docs/api/README.md](docs/api/README.md).

Create an **enrollment key** for each lab and deployment wave:

```powershell
uv run udcs-controller create-enrollment-key --created-by itadmin --lab "CS Lab B" --max-uses 60 --ttl-minutes 2880
```

- **Limits:** a key enrolls at most `--max-uses` PCs before it expires. It is never stored on the PCs; each PC gets its own credential.
- **Approval:** new nodes stay *pending* until an admin approves them, unless you pass `--auto-approve`.
- **Revocation:** revoke the key after the wave.

### 2. Install the agent on lab PCs (IT)

**Recommended: the MSI.** It is one file that installs, upgrades and removes the agent, and it appears in *Apps & features*.

**Download:** [udcs-agent-0.1.0-x64.msi](https://github.com/Yash-200608/UDCS/releases/download/agent-v0.1.0-trial/udcs-agent-0.1.0-x64.msi) from the [latest release](https://github.com/Yash-200608/UDCS/releases/latest). SHA-256 `ba86208e376418d1de13d261e1274519990e363a36088450a53693bdda828ec6`. The MSI is unsigned, so Windows SmartScreen warns on double-click: choose *More info*, then *Run anyway*.

| Target | How |
|---|---|
| One PC | Double-click `udcs-agent-<version>-x64.msi`. The wizard asks for the controller URL, the lab key (masked), an optional campus CA file and an optional node name. Leave the URL and key empty to install now and enroll later. |
| A whole lab, silently (Intune, ConfigMgr, GPO) | `msiexec /i udcs-agent-0.1.0-x64.msi /qn CONTROLLER_URL=https://udcs.campus.edu:8443 ENROLLMENT_KEY=<lab key> CA_BUNDLE=\\deploy\campus-ca.pem /l*v C:\Windows\Temp\udcs-install.log` |
| Upgrade | Install the newer MSI. The node identity, policy and checkpoints are kept. |
| Uninstall | `msiexec /x <msi> /qn` keeps the identity. Add `REMOVEDATA=1` to remove it too. |

**What the install does:**
- **Program files:** puts the agent and a private Python runtime in `C:\Program Files\UDCS\Agent`. That folder is admin-writable only.
- **Data folder:** locks `C:\ProgramData\UDCS\agent` to SYSTEM and Administrators.
- **Service:** registers `UDCSAgent` as LocalSystem, delayed automatic start, restart on failure.
- **Logon helper:** registers the session helper, which reports only idle time and full-screen state.
- **Enrollment:** enrolls the PC if a URL and key were given. Enrollment is skipped if the PC is already enrolled.

**Build the MSI** on a build machine with the repository, `uv`, the .NET 8 SDK and WiX 5:

```powershell
dotnet tool restore
```
```powershell
uv run python tools/build_msi.py
```

The build prints the MSI path and SHA-256. Check the built file without installing it:

```powershell
powershell -NoProfile -File tools\inspect_msi.ps1 dist\udcs-agent-0.1.0-x64.msi
```

- **Code signing:** the MSI is **unsigned**. Sign it with your organisation's certificate before a wide rollout, otherwise Windows SmartScreen warns on double-click.
- **Script install:** an alternative exists, along with how to operate and remove nodes. See [docs/deployment/windows-agent.md](docs/deployment/windows-agent.md).
- **Reboot-to-restore products** (such as Deep Freeze): exclude `C:\ProgramData\UDCS`, or each reboot discards the node's identity and checkpoints.

**Check a PC:**

```powershell
Get-Service UDCSAgent
```
```powershell
& "C:\Program Files\UDCS\Agent\python\python.exe" -I "C:\Program Files\UDCS\Agent\run_agent.py" status
```

### 3. Approve nodes and manage eligibility (administrators)

- **Approve, pause or remove nodes** through the admin API:
  - `POST /admin/nodes/{id}/approve`
  - `POST /admin/nodes/{id}/state {"admin_state": "maintenance"}`
  - `POST /admin/nodes/{id}/revoke`
- **User-code eligibility** is off for every node by default. A node can run researchers' own code only when user code is enabled on the controller and in the agent, and an administrator marks that node eligible after its exposure audit:

  ```powershell
  udcs admin nodes
  ```
  ```powershell
  udcs admin audit-upload <node> <report.json>
  ```
  ```powershell
  udcs admin user-code allow <node> --reason "passed exposure audit"
  ```

  See [docs/operations/node-eligibility.md](docs/operations/node-eligibility.md).
- **Environments:** approve Python environments, which are prebuilt and wheel-only (researchers can't install packages on lab PCs). Publish one with `udcs env push <site-packages> --name ... --python 3.12 --platform win_amd64`, then approve it with `POST /admin/packages/{digest}/approve`.

### 4. Run jobs (researchers)

Install the client with `uv sync` and run it as `uv run udcs ...`, or install the `client/` package. Full guide: [docs/guides/researcher-client.md](docs/guides/researcher-client.md).

**Sign in.** The password is read from a hidden prompt only:

```powershell
udcs --server https://udcs.campus.edu:8443 login --username alice
```

**Built-in catalog workloads** need no code, which makes them good for testing the pool:

```powershell
udcs submit --catalog cpu --units 100000 --name smoke-test
```
```powershell
udcs watch <job-id>
```
```powershell
udcs fetch <job-id>
```

**Your own code (a package).** This needs user code enabled and eligible nodes:

```powershell
udcs init my-analysis          # writes udcs.toml and main.py
```
```powershell
cd my-analysis
```
```powershell
udcs env use <environment>     # pick an approved environment, then pin what you import
```
```powershell
udcs check                     # validate locally and against the controller, upload nothing
```
```powershell
udcs submit                    # package, upload (resumable), submit
```
```powershell
udcs status <job-id>
```
```powershell
udcs logs <job-id>
```
```powershell
udcs fetch <job-id>            # downloads outputs and verifies every hash
```

**Inside a run:** the working folder holds `src/`, `inputs/<dataset>/` (read-only), `config.json` and `out/`.
- **Results:** write them to `out/` only.
- **Moving between PCs:** to survive a move, save state in `state/checkpoint.bin` (at most 1 MiB). It is restored before your code starts again.
- **Network:** the run has no network access.

Other commands:

| Command | Purpose |
|---|---|
| `udcs cancel <id>` | Cancel a job, or every unfinished task of an array |
| `udcs groups` | List your arrays and gangs |
| `udcs dataset list / add / push` | Approved datasets |
| `udcs whoami`, `udcs logout` | Session |

### 5. Parallel jobs: arrays and gangs

**Task arrays.** N independent tasks run across many PCs. This suits parameter sweeps, Monte Carlo runs and batch inference.

```powershell
udcs submit --tasks 50 --max-failures 5
```

- **Task inputs:** each task sees `UDCS_TASK_INDEX` and `UDCS_TASK_COUNT`.
- **Reclaimed PCs:** a PC reclaimed by a student costs only that one task, which is retried elsewhere.
- **Results:** `udcs fetch <group>` writes each task's verified outputs to `task-<i>/`.
- **Fair share:** one big array can't hide other users' jobs from the scheduler.

**Gangs (distributed training).** N ranks start together, each on a different PC with the same GPU model, or not at all.

```powershell
udcs submit --gang 2
```

- **What each rank gets:** `RANK`, `WORLD_SIZE`, `MASTER_ADDR` and `MASTER_PORT`.
- **Failure handling:** if any rank is lost, the whole gang is requeued from its checkpoint.
- **PyTorch on Windows:** it supports only the **Gloo** backend, and Gloo crashes on CUDA tensors (measured). DDP code must therefore exchange gradients on the CPU. The working pattern, with a local runner, is in [examples/ddp_train](examples/ddp_train/README.md).

**Real multi-PC gangs aren't usable yet.** They need all of these:
- user code enabled;
- `GANG_NETWORK_ENABLED` switched on;
- lab networks that the readiness check accepts (Private or Domain);
- a second machine to validate on.

See [ADR 0005](docs/decisions/0005-parallel-and-distributed-jobs.md) and [the M6c design](docs/design/m6c-gang-network.md).

---

## Security model

- **Student first:** the governor yields the PC to local use within a bounded time and never keeps a PC awake.
- **No inbound ports on lab PCs:** the agent service listens on nothing (budget B6).
- **Sandboxed workloads:**
  - Each workload runs in an LPAC AppContainer inside a Job Object, under a restricted token, with no network by default.
  - Only gang ranks may get network access, and only once M6c is enabled. Even then it is limited to private networks, peers only, and confined by per-job firewall rules.
- **Credentials:**
  - A node's credential is DPAPI-encrypted on that machine.
  - Lab keys are single-wave, use-limited and never stored on PCs.
  - Passwords come from hidden prompts only.
- **Integrity:**
  - Results are content-addressed and re-verified by hash on download.
  - Reports are fenced by attempt.
  - Every administrative action is audited.
- **Threat model:** [docs/security/threat-model.md](docs/security/threat-model.md). The sandbox is not a VM: kernel or driver exploits can cross it. That is why user code stays off until the ADR 0001 lab-image gate passes.

---

## Development

You need Python 3.11 or newer and [uv](https://docs.astral.sh/uv/). The agent, the sandbox tests and the MSI need Windows.

```powershell
uv sync
```
```powershell
uv run pytest controller client shared node_agent      # unit and integration tests
```
```powershell
uv run pytest tests/e2e                                 # real TLS controller + real agents, ~15 min
```
```powershell
uv run ruff check .
```
```powershell
uv run ruff format --check .
```
```powershell
uv run python tools/openapi_snapshot.py --check         # API drift check (regenerate without --check)
```

- **Tests use SQLite.** Set `UDCS_TEST_DATABASE_URL=postgresql+psycopg://...` to run them on PostgreSQL, as CI does.
- **The e2e tests share one PC between two agents.** They are sensitive to load: run them on a quiet machine.
- **CI** (`.github/workflows/ci.yml`) has three jobs:
  - `lint`;
  - `test-postgres`, which runs migrations, controller and client tests on PostgreSQL;
  - `test-windows`, which runs the full suite on Windows.
- **Migrations** are Alembic, in `controller/src/udcs_controller/database/migrations/versions/`. A migration must never rebuild `jobs` on SQLite, because a rebuild cascades deletes. Use `batch_alter_table(..., recreate="never")` and copy the data-survival tests (`test_migration_00xx.py`).
- **Engineering rules** for humans and AI collaborators: [CLAUDE.md](CLAUDE.md). Record decisions as ADRs in `docs/decisions/`, and keep `DEVELOPMENT_STATUS.md` current.

**Run a local trial** (two terminals, everything on one PC):

```powershell
$env:UDCS_DATABASE_URL = "sqlite:///./var/udcs.db"
```
```powershell
uv run udcs-controller migrate
```
```powershell
uv run udcs-controller create-admin --username itadmin
```
```powershell
uv run udcs-controller serve --ssl-certfile server.pem --ssl-keyfile server.key
```

In a second terminal. The enrollment key is read from an environment variable or a prompt, never from the command line:

```powershell
$env:UDCS_ENROLLMENT_TOKEN = "<key from create-enrollment-key>"
```
```powershell
uv run udcs-agent --data-dir .\var\agent enroll --controller-url https://localhost:8443 --ca-bundle ca.pem
```
```powershell
uv run udcs-agent --data-dir .\var\agent run
```

Other agent commands:

| Command | Purpose |
|---|---|
| `udcs-agent discover` | Print the detected hardware |
| `udcs-agent status` | Protection level, presence, usage, workloads |
| `udcs-agent diagnose-gpu` | GPU execution-context diagnostic |
| `udcs-agent audit-exposure` | Sandbox exposure audit for user-code eligibility |

---

## Documentation map

| Topic | Where |
|---|---|
| Current status, gates, decisions awaiting the founder | [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md) |
| Architecture and milestone plan | [docs/architecture/README.md](docs/architecture/README.md) |
| Execution pipeline, node operating model, data model, agent protocol | [execution-pipeline.md](docs/architecture/execution-pipeline.md) · [node-operating-model.md](docs/architecture/node-operating-model.md) · [data-model.md](docs/architecture/data-model.md) · [agent-protocol.md](docs/architecture/agent-protocol.md) |
| Decisions (ADRs) | [0001 isolation](docs/decisions/0001-workload-isolation.md) · [0002 packaging](docs/decisions/0002-user-code-packaging.md) · [0003 package execution](docs/decisions/0003-package-execution.md) · [0004 token identity](docs/decisions/0004-workload-token-identity.md) · [0005 parallel and distributed jobs](docs/decisions/0005-parallel-and-distributed-jobs.md) |
| Researcher guide | [docs/guides/researcher-client.md](docs/guides/researcher-client.md) |
| Deploying the agent (MSI and script) | [docs/deployment/windows-agent.md](docs/deployment/windows-agent.md) |
| Deploying the web portal and console | [docs/guides/web-deployment.md](docs/guides/web-deployment.md) |
| Node eligibility for user code | [docs/operations/node-eligibility.md](docs/operations/node-eligibility.md) |
| API, settings and the OpenAPI snapshot | [docs/api/README.md](docs/api/README.md) |
| Threat model | [docs/security/threat-model.md](docs/security/threat-model.md) |
| Gang network design and experiments | [docs/design/m6c-gang-network.md](docs/design/m6c-gang-network.md) |
| Acceptance evidence (per machine, no host names) | [docs/acceptance/](docs/acceptance/) |

---

## Known limitations

- **Tested on one PC only.** Nothing has run on a real lab image or across two physical machines yet. Several gates depend on that: ADR 0001 gate 2, the M6 speedup test and inbound gang networking.
- **Researchers' own code is switched off by default.** Turning it on needs decision D-5 and the lab-image review.
- **Gang networking is switched off.** Inside a gang rank, DNS lookups still work (a small exfiltration channel, accepted for now). The readiness check refuses Public-category networks.
- **Accounts are local.** There is no university SSO, password reset or MFA yet.
- **The MSI is unsigned,** and MSI-to-MSI upgrades and enrollment through the MSI are untested.
- **PostgreSQL locking** for gangs and fairness is designed but not yet proven by tests. CI runs PostgreSQL for controller tests in general.
- **PyTorch environments.** A 4.3 GB, 16,000-file PyTorch environment holds DLLs up to 1 GiB, so an administrator must publish it (`max_environment_file_bytes`, 2 GiB by default).

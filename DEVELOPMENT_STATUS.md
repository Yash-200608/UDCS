# Development Status

_Last updated: 2026-12-25. Development checkpoint on branch `feature/udcs-background-agent-m15`. This is **not** a release, and Milestone 1.5 is **not accepted**._

## 2026-12-30: restricted workload token (ADR 0004) and a portal code editor

Local development. **User code stays disabled in every shipped setting; nothing deployed; the installed `UDCSAgent` service was not touched.**

**Portal to GPU [tested on one PC].** `test_code_written_in_the_portal_trains_on_the_gpu`: the CIFAR-10 script typed into the portal's editor, approved environment and dataset chosen there, submitted, trained, then the job page, log, output downloads and "back to the code" read through the portal. Real portal, controller, agent, AppContainer and CUDA; 147 s to finish; downloaded `model.pt` reloads to its recorded 59.49 %.

| Gate | In that run |
|---|---|
| Restricted token of ADR 0004 | **Partly.** A test identity (logon SID enabled, user deny-only) from a normal account. SYSTEM and the service SID were not exercised |
| Agent running as LocalSystem, node eligibility, exposure audit | **Simulated** (flag, synthetic report) |
| Nobody using the PC; no other GPU use | **Simulated** |
| Hard page faults | **Simulated idle, opt-in, at most 900 s**: 81 or more readings above 500/s were hidden |
| Browser | A test client, not a real browser; the new pages have not been looked at |

**Earlier attempts, kept in `udcs-test-results/portal`:**

- Failed with `No module named 'modulefinder'`: an agent's tests revoked the session's logon SID from the shared Python folder while the job imported. Not a product fault; only one such test may run at a time.
- Stalled, paused for over 10 minutes. The temp folder was in the indexed user profile and Windows Search read the staged files. **Design finding:** the paging signal is not smoothed (CPU is), and one reading above 500/s restarts the 30 s calm period, so periodic bursts from unrelated programs can hold a paused job indefinitely. No policy was changed.
- Failed in the test itself (wrong response key).

**[tested] Full suite on this code:** 2916 passed, 42 skipped, 0 failed (private temp folder).

**Restricted token.** Implemented with 35 or more tests from a normal account. **Not run as LocalSystem, and the second-machine measurement the ADR puts first was not done.** An independent review's findings were fixed: leftover workload folders no longer stop the node after a restart; grants refuse links; LocalSystem never launches with the old token.

**Portal editor.** `/projects/write`, editing from the workspace, and from a job back to its code. One `main.py` up to 256 KiB, one open project per session.

**Open before user code can be enabled:** a LocalSystem service run and the second machine or lab image; the ADR 0001 gate 2 audit, which `m3_exposure_audit.ps1 -AsSystem` can no longer run as a scheduled task (the task has no service SID); the D-5 experiment script no longer matches this code; a junction left in a workload folder still blocks lending after a restart; child Python processes skip the `mkdtemp` workaround; M1.5 acceptance and the eligibility procedure.

## 2026-12-30: batched upload checks

The client now asks `POST /blobs/check` about up to 500 files at a time instead of starting an upload for each. Only the caller's own blobs are reported, by size and within their upload limit; everything else takes the unchanged per-file path (quota, limits, resume). A controller without the route (404/405) is used file by file. Threat T68.

Same PC, inputs, command, timings (15 s heartbeat, 120 s lease), idle PC and simulation as the 572.58 s seeded run. One run of each.

| | Before | Batched |
|---|---|---|
| Requests asking "do you have this?" | 16,459 | 36 (35 checks + 1 upload begin) |
| `udcs env push` | 112 s | **16 s** (-86 %) |
| Full pytest | 572.58 s | 527.11 s (-8 %) |
| of which training | 109 s | 193 s |
| Full pytest less training | 464 s | 334 s (-28 %) |

- **[tested]** Both runs: attempt 1, four pause/resume cycles, `udcs fetch` exit 0, fetched hashes match; reloaded models give their recorded accuracy (59.83 % before, 59.91 % batched).
- **Total time fell less than the push** because training took 84 s longer in the batched run. The cause was not measured; the change does not touch training. "Less training" is arithmetic on one sample, not a second measurement.
- **Cache:** 16,060 blobs loaded; all 16,063 files hashed afterwards with no mismatch.
- **Compatibility [tested against the previous commit]:** a new client works with an older controller (405 fallback, and it assumes the older single file limit). **An older CLI or portal does not work with the new controller**: it rejects the new policy field. Upgrade clients first.
- Also fixed in review: the ownership query no longer scans all blobs; a network drop during upload is an error message, not a traceback; identical files are uploaded once.
- **Open:** no per-user rate limit on this route (as on other signed-in routes); a blob whose stored file is lost is still answered "owned" by the per-file path (older).
- **Noted on this PC:** an older `UDCSAgent` service (installed 2 December, LocalSystem) is running. It is not part of these runs and was not touched; it was running during the earlier runs too. Earlier notes that no installed service was present were wrong.

## 2026-12-30: CIFAR-10 with the verified seed cache, timed against a fresh upload

Same PC, inputs, command, timings (15 s heartbeat, 120 s lease) and simulation (idle desktop, no other GPU use). One run of each.

| | Fresh | Seeded | Saved |
|---|---|---|---|
| Full pytest | 2042.29 s | 572.58 s | **72.0 %** |
| `udcs env push` | 1202 s | 112 s | 91 % |
| `udcs dataset push` | 8 s | 0 s | |
| Submit to assigned | 10 s | 24 s | |
| Assigned to running (download, staging) | 484 s | 131 s | 73 % |
| Running to succeeded | 317 s | 227 s | |
| of which training | 180 s | 109 s | |
| Everything else | 21 s | 79 s | |

| Requests | Fresh | Seeded |
|---|---|---|
| Upload begins, client | 16,459 | 16,459 |
| Upload chunks, client | 16,548 | 1 |
| Upload completes, client | 16,054 | 1 |
| Node blob downloads | 16,053 | 0 |
| Agent output begins / chunks / completes | 4 / 3 / 4 | 4 / 3 / 4 |
| Non-2xx on these | 0 | 0 |

- **Cache:** 16,057 blobs loaded. Every file hashed before the run and after it: no mismatch. Afterwards 16,060 files (4,492,805,137 bytes); the 3 new ones are this run's outputs.
- **Outputs:** both runs' fetched files match their receipts, and each reloaded `model.pt` reproduces its recorded accuracy (59.91 % fresh, 59.83 % seeded; training is not bit-reproducible).
- **Read with care:** the fresh run shared the PC with code edits, test runs and agents; the seeded run did not. The training, pause and "everything else" differences are not evidence about the cache. The upload and download savings follow from the request counts.
- **What still costs time:** the client still asks about every file (16,459 begins), and the seeded total includes copying and verifying the cache and saving back to it.

## 2026-12-30: shipped lease timings, portal job memory, waiting causes, test seed

Local development only; one PC. User code stays disabled in every shipped setting. This section supersedes the items below that it closes.

- **[tested] CIFAR-10 at the shipped 15 s heartbeat and 120 s lease**, unseeded: env push 1,202 s; job running 494 s after submit and succeeded at 811 s, attempt 1, five pause/resume cycles; 180 s training; test accuracy 59.91 %. Fetched files match their recorded hashes and the reloaded `model.pt` gives the same 59.91 %. Same simulation as below (idle desktop, no other GPU use), agent as the interactive user.
- **[tested] Portal job memory.** GPU projects default to 4,096 MB (others 256), editable, range-checked, kept when a submit is refused.
- **[tested] Why a GPU job waits** (`GET /jobs/{id}`, portal job page, `udcs status`/`watch`). A researcher gets fixed text from their own job's state; no node is read. `manage_jobs` gets possible causes from fresh heartbeats; missing or stale data gives no cause. Threat T67. Scheduling is unchanged.
- **[tested with small fixtures] Test seed cache** (`tests/README.md`): the CIFAR test reuses verified blobs from `%USERPROFILE%\udcs-test-cache` by default. Seeded with 16,057 blobs (4.3 GB) from the run above. A full seeded run is compared above.
- **[tested] Full suite** in a private temp folder: 2,757 passed, 41 skipped, 0 failed. The earlier install-guard failures came from the shared `%LOCALAPPDATA%\Temp` ACL, which was left as it is.

**Open:**

- A gang's owner still sees the exact number of nodes offering (`groups_router.py`), with no small-pool threshold. Older than this work; needs a decision.
- Job logs show researchers when a job paused or resumed and eviction codes such as `memory_critical` (T67 residual).
- A manager can be shown a cause for a node that could never run the package (wrong Python version, say).
- The seed cache is never pruned, and checks the permissions of its own folders only.
- Still open from below: the approval gates, the installed service, publish time, `DataLoader` workers, checkpoint size.

## 2026-12-29: CIFAR-10 through controller, agent, sandbox and fetch

`udcs env push` → `submit` → scheduler → agent → AppContainer → `udcs fetch` for `examples/cifar10_train`, in the opt-in test `test_cifar10_example_trains_end_to_end`. Everything ran on one PC, **the agent as the interactive user, not the LocalSystem service**. User code stayed disabled in every shipped setting.

- **[tested]** The job succeeded on attempt 1 (301 s from submit). RTX 3060, torch 2.14.1+cu126, 5 epochs, test accuracy 44.3 → 59.4 %. The fetched `model.pt`, reloaded outside the sandbox, gives the recorded 0.594.
- **Simulated, in the test process only:** an idle desktop, and zero GPU use by everything except UDCS. Without them a GPU job is not offered while someone uses the PC, and is held while other GPU use is above 10 % (the desktop compositor alone used 20 to 30 % here). CPU, memory and paging rules acted on the real machine. No shipped policy value changed.
- **That run used a 5 s heartbeat and 60 s lease**, shorter than the shipped 15 s and 120 s: a test edit had moved the timing markers off the test. They are restored; the run was not repeated with them.
- **Full suite:** 2625 passed, 39 skipped, 4 failed. Two were this change (the API snapshot, regenerated; the misplaced markers) and pass on rerun. Two, in `tests/test_install_agent_guards.py`, fail because an unknown account on this PC has Modify on the temp folder, which the installer correctly refuses.
- **The retry reused blobs** from a stopped run (env push 115 s instead of about 1,500 s). The download path had completed in that stopped run; it was not repeated.
- **Fixed, each found by a run or review:** `import torch` in the sandbox (`_overlapped` stand-in); files up to 2 GiB in approved environments, administrator upload only; staging off the heartbeat thread; publishing 16,000 files no longer queries once per file, and publish/complete wait 600 s instead of 30 s; a staging `OSError` (here: path over 260 characters) now fails the attempt instead of leaving it `staging` with a renewing lease forever.
- **[observed] Paused during start-up:** the workload was paused and resumed four times and reached epoch 1 about 3 minutes after launch; later epochs took about 10 s each. DLL paging during import is the likely cause (355 hard faults/s in one sample), **not confirmed**: the governor's reason list was empty when sampled.

**Open, before researchers can use this:**

- User code stays off: D-5/ADR 0004, the lab-image audit (ADR 0001 gate 2), M1.5 acceptance and an eligibility procedure.
- The installed LocalSystem service path is untested (installing needs separate approval).
- A GPU job on a PC in use waits, by policy. The operator sees no `gpu_demand` reason until UDCS itself uses the GPU.
- Publishing this environment takes about 25 minutes (one request per file).
- The portal's submit passes no job memory, so torch jobs get the 256 MiB default (**not verified** to fail). `DataLoader(num_workers>0)` fails in the sandbox. Checkpoints are capped at 1 MiB.
- Paths: with long paths off, a data directory much deeper than the default `C:\ProgramData\UDCS\agent` cannot stage this environment.
- Upgrade order: a CLI or portal older than this change rejects the new policy field, so upgrade clients before the controller. An administrator demoted mid-upload can still finish that upload (at most 24 h).
- A staging failure on one node is retried at most 3 times, and nothing excludes that node, so a single node with a full disk can use every attempt.
- `examples/ddp_train/udcs.toml` has the empty-digest defect fixed here for CIFAR-10.

## 2026-12-29: CIFAR-10 single-GPU training inside the sandbox (experiment)

`examples/cifar10_train/src/train.py`, unmodified, through `launch_package` with the dataset at `inputs/train` (read-only). Same machine and limits as the spike below: **interactive user, not the service; user code stayed disabled**; an experiment-only wrapper registered the empty `_overlapped` module.

- **[measured]** torch 2.14.1+cu126, torchvision 0.29.1+cu126, 5 epochs, batch 128, seed 42: test accuracy 44.5 → 59.5 %, loss 1.749 → 1.150, training loop 45.3 s (69.7 s with start-up). Network refused and the dataset not writable from inside the sandbox.
- **[verified outside the sandbox]** `out/model.pt` (381,489 bytes) loads with `weights_only=True`, and re-evaluating it on the 10,000 test images gives 0.5947, matching `out/metrics.json`.
- **[measured] Publishing blocker:** 7 torch DLLs exceed `max_file_bytes` (256 MiB); the largest is 1,060,440,576 bytes. The test environment was 4.31 GB in 16,333 files.
- **[not verified]** publishing/approving the environment and dataset, submission through the controller, the LocalSystem service, the ADR 0004 token.

## 2026-12-29: PyTorch training inside the sandbox (throwaway spike)

UDCS's own test script, launched with `AppContainerIsolation.launch_package` (LPAC, no network) on 262cc47030b1: torch 2.14.1+cu126, Python 3.12.10, RTX 3060, driver 621.24. **Run as the interactive user, not as the LocalSystem service**; user code stayed disabled. The harness was not committed.

- **[measured] Blocker:** `import torch` fails in the unmodified sandbox. It loads `unittest.mock` → `asyncio` → `_overlapped`, which is refused a socket at load time (`WinError 10013`).
- **[measured] Workaround, sandbox unchanged:** with an empty `_overlapped` module registered in `sys.modules` before the import, torch imports, finds the GPU, trains a small CNN for 100 steps with mixed precision (loss 2.353 → 2.167, peak 177 MiB VRAM), runs SVD and FFT, and saves the model to `out/`. Anything that really uses asyncio would still not work.
- **[measured] `DataLoader(num_workers=2)` fails** (`WinError 5`): jobs must use `num_workers=0`. Network connections are refused, as intended.
- **[not verified]** the installed service (session 0), the ADR 0004 token, real model sizes, a published torch environment, long runs.

## 2026-12-25: open, end-to-end setup times out on the CI Windows runner

- **[verified]** CI run 51763242961 on `main` (`7b71948`) failed twice. Each time 2502 tests passed, 38 were skipped and one end-to-end setup raised `httpx.ReadTimeout`, in a different test: once on the third request, once on the first. A similar single timeout was seen in one branch run made before the connection limits existed.
- **[tested]** Replaying the setup requests on the development PC: 1500 idle runs had no request over 3 s. With the CPU overloaded, many requests took over 3 s and the slowest 5.16 s, against the client's 5 s default.
- **Not known:** whether the runner is merely slow or the server really hangs.
- **[implemented]** The end-to-end fixtures now report threads, the event loop, connections and tasks when a request takes over 3 s or times out (`tests/e2e/conftest.py`). It diagnoses; it fixes nothing.
- **[verified]** CI run 51805678446, the first with this report, did not repeat the timeout. It failed instead because Windows refused a read of `governor.json` while the agent was replacing it, which was reproduced locally. **[tested]** `udcs-agent status` and the two agent tests that read the file now retry a refused read (`governor/engine.py` `read_status`).
- **[verified]** Two later passing runs each had one slow request (heartbeat 8.1 s, enrollment 8.4 s). **[implemented]** CI now keeps the reports of slow requests as the `slow-request-reports` artifact, also when tests pass. Each is one snapshot, taken 3 s into the request. The cause is still not known.
- **[tested]** Route setup on a fresh server takes under 10 ms, so it does not explain the timeouts (first login 0.13 s, 0.21 s on one core). The end-to-end clients now wait 30 s instead of 5 s. This stops slow replies failing the build; it does not explain or fix them.

## 2026-12-25: cost of a parsed body bounded (threat T66)

Merged into `main` (`a1b6d38`).

A signed-in user could make the controller allocate about 470 MiB and stall the event loop with one 16 MiB body, because what a body costs follows its number of JSON values, not its size.

**Options measured** (scratch scripts, Python 3.12, this PC):

| Option | Finding | Decision |
|---|---|---|
| Parse in a thread | Worst event-loop gap 0.47 s against 0.56 s on the loop: the parser holds the GIL | rejected |
| Smaller byte limits | 4 MiB of `{"":0}` is still 114 MiB, and a 50,000-file manifest needs about 8 MB | rejected |
| Parse in another process | The result has to come back and be rebuilt as the same Python objects; not measured | rejected as more machinery for the same memory |
| Count values before parsing | Memory follows the count. Counting 16 MiB takes 0.03 s without strings and 0.3 to 0.4 s when it is all quotes, in steps of a few ms as the bytes arrive | adopted |

Measuring what the count still admits showed it was not enough on its own: validation errors dominated. 125,000 `{}` where files belong made 375,000 errors (about 480 MiB), and FastAPI's 422 echoed each one's input; an audit inside the value limit reached +3.5 GiB and stalled `/healthz` for 27 s.

- **[implemented, tested]** A limit on JSON values per route (`core/json_values.py`, table in `docs/api/README.md`), counted as the bytes arrive, outside strings only; a body with a NUL byte is 400, so UTF-16 and UTF-32 cannot hide structure from the count.
- **[implemented, tested]** The check before a large body now includes the route's permission: a student's large upload to the exposure-audit route is 403 and unread.
- **[implemented, tested]** Request contracts stop early (`udcs_shared/contract.py`: unknown members in one error; `FailFast` on long lists), and a 422 lists at most 20 errors without their input. **API change:** `input`, `ctx` and `url` are gone from 422 details; no client in this repository read them.
- **[measured]** `tools/experiments/request_memory.py`, one PC, loopback, SQLite. "Before" is this branch without this change.

  | Scenario (one request unless said) | Before | After |
  |---|---|---|
  | 16 MiB of empty arrays, signed in | +462 MiB, `/healthz` 0.43 s, 422 | +4 MiB, 0.01 s, 413 |
  | The same, no credential | +7 MiB, 401 | +7 MiB, 401 |
  | 16 MiB of small objects inside the new limit, `/packages` (`accepted-dicts`) | +597 MiB, 0.90 s | +166 MiB, 0.07 s |
  | 16 MiB of wrong values, `/packages` (`accepted-errors`) | +453 MiB, 0.64 s | +148 MiB, 0.07 s |
  | 16 of `accepted-dicts` at once | +2047 MiB, 4.33 s | +1285 to 1697 MiB, 0.53 to 1.08 s |
  | 16 MiB of small objects, exposure audit (admin) | +2642 MiB, 18.4 s | +245 MiB, 0.24 s |
  | 16 MiB of wrong values, exposure audit (admin) | +3487 MiB, 27.3 s | +148 MiB, 0.14 s |
  | 16 enrollments of unknown members, no credential | +185 MiB, 0.68 s | +44 MiB, 0.11 s |
  | 16 jobs of unknown members, signed in (`accepted-jobs`) | +169 MiB, 0.76 s (the review) | +47 MiB, 0.15 s |
  | Largest environment manifest (legitimate, 6 MiB) | not measured | +80 MiB, 0.16 s |
  | Largest exposure audit (legitimate, 15 MiB) | not measured | +285 to 287 MiB, 0.81 to 0.94 s |

  "Before" for the accepted shapes was measured with the value limit already in place but not the error bounds (those bodies are inside the limit, so it does not change them), and for the enrollments with everything but the bounded contracts in `agent_api` and `hardware`.
- **[reviewed, then fixed]** An independent read-only review got no body past the value count, the route limits or the permission check. It found four gaps, each now fixed with a test that failed first: the controller's own request models (`POST /jobs` and others) had no bound on errors; lists within their `max_length` multiplied errors (65,000 from one job sync); the package limit refused the densest legal config; and the "+64 MiB" first measured after the change was the sign-in's password hashing, not the request (the experiment now signs in on a separate server process). Two tests now walk every route's body model, so a new model cannot silently miss either bound.
- **Measurement note:** 16 at once depends on the server process's state: 1285 to 1391 MiB with the tool as first committed (warmed by a sign-in), 1689 to 1697 MiB on a cold one. The other rows agree between the two.
- **[tested]** Legitimate maxima are accepted: 50,000-file environment with 5,000 lock entries and a full config (and 100,000 files under a raised policy), 10,000 outputs, 200,000 audit findings, a full job sync with 640,000 commas and brackets in its log lines. A seeded test compares the count with the parser over 500 random documents split at random places.
- **[not verified]** a real LAN, the installed Windows service and MSI, Linux, and the portal and console by hand against the shorter 422 (their automated tests pass).
- **[reviewed, then fixed]** A second review, after `main` was merged in, found three things, each now fixed with a test that failed first: an over-long package or dataset name was repeated in the 422 (one request, about +780 MiB as the review measured it; names are now limited to 100 characters before anything else looks at them); with a raised `max_config_bytes`, a manifest under 256 KiB was held to 65,536 values; and a lone surrogate in `config` returned 500 (now 422). An earlier note here said any member name with a lone surrogate gave 500; the review could not reproduce that outside `config`.
- **Not a ceiling:** the 1.3 to 1.7 GiB below is for the shape measured. The shared budget counts received bytes, not parsed size, so more requests with smaller bodies can also add up. A per-account limit on large requests in progress is the follow-up.
- **Still open (T66):** a body inside the limits still costs memory in proportion to its size (16 at once: 1.3 to 1.7 GiB), and parsing is still on the event loop. Much of it is Python's text decoding: one 16 MiB string takes +32 MiB to parse as ASCII and +128 MiB with one character outside the Basic Multilingual Plane.

- **[tested]** Full suite, SQLite, on the final code: 2595 passed, 39 skipped, 2 failed (33 min). The failures were the end-to-end tests `test_lost_node_job_resumes_on_another_node_from_the_central_checkpoint` and `test_cancelling_a_running_package_kills_it_and_cleans_up`: timeouts, with the agents reporting `no new work: level constrained`, while the PC was in use and running other work. They failed again when run alone. Minutes later both passed on the code before the review fixes and then on the final code, unchanged. Load is the likely cause, not proven. The full suite on the code before the review fixes had passed with 0 failures.
- **[tested]** Controller tests on a throwaway PostgreSQL 16 cluster: 620 passed, 3 skipped (SQLite only), on the final code.

## 2026-12-25: credential checked before a large body (threat T66)

Branch `Yash/amazing-moser-45ec9c`, on top of `557fc55`. Merged into `main`.

FastAPI reads and parses a body parameter before any dependency runs, so the five routes that take large JSON bodies did that for callers with no credential. The two chunk-upload routes did not: they take no body parameter and already refused first.

- **[implemented, tested]** On every route that allows more than 256 KiB, a request that declares more, or declares no length, has its user session or node credential checked before any of the body is read. The check calls the same functions as the route dependencies (401, or 403 for a revoked node), writes nothing (a rotated node credential is still promoted by the route) and holds no database connection while the body arrives. A declared length of 256 KiB or less costs no extra query and is held to 256 KiB, so ordinary job syncs are unchanged.
- **[measured]** `tools/experiments/request_memory.py` (`--only routes`, `budget`, `parse`, `parse-signed-in`), one PC, loopback, SQLite, on `557fc55` and after:

  | Scenario | Before | After |
  |---|---|---|
  | Headers only, 3 MiB declared, no credential: 5 JSON routes | controller waits for the body | 401 |
  | The same: 2 chunk routes | 401 | 401 |
  | 32 `POST /packages` of 16 MiB held one byte short, no credential | +273 MiB; 16 held, 16 got 503 | +6 MiB; all 401 |
  | Signed-in 8 MiB chunk upload meanwhile | 503 | 200 |
  | One 16 MiB body of empty arrays, no credential | +475 MiB peak, `/healthz` up to 0.64 s | +7 MiB |
  | The same, signed in | +475 MiB peak, `/healthz` up to 0.62 s | +476 MiB, 0.77 s (unchanged) |

- **[reviewed]** A read-only adversarial review (path forms, framing tricks, duplicate headers, pool and thread exhaustion) got no body over the limit and found no difference between the check and the dependencies.
- **[tested]** Full suite, SQLite: 2481 passed, 30 skipped, 1 failed. The failure was `test_offline_node_last_confirmed_active_keeps_lending_under_protection` (end to end, agent); it then passed 6 of 6 runs without any change, so load during the full run is the likely cause, not confirmed. Controller tests on a throwaway PostgreSQL 16 cluster: 521 passed, 3 skipped (SQLite only).
- **[not verified]** a real LAN, the installed Windows service and MSI, Linux, the portal and console against an expired session with a large upload.
- **Still open (T66):** a holder of any valid session or node credential can still send large bodies and have them parsed, on the event loop; permissions are checked only after the body. A refused client that needs longer than the header timeout to finish sending may see a closed connection instead of the 401.

## 2026-12-24: limits on slow and numerous clients (threats T64 to T66)

Branch `Yash/adoring-cannon-674fff`, on top of the slow-upload fix (`114b7f8`). Merged into `main` (`c25aac4`).

Before this, a client needed no credential to make the controller hold a 16 MiB body for as long as it liked, and nothing limited how many clients did.

- **[implemented, tested]** a size limit per route (sign-in 8 KiB, anything unlisted 256 KiB), a body idle timeout and minimum rate (408), one shared budget for large bodies (503 with `Retry-After`), a header and TLS handshake timeout, a connection limit and a per-address cap. `udcs-controller serve` and the Windows service both apply them. Settings and limits: [docs/api/README.md](docs/api/README.md).
- **[measured]** `tools/experiments/request_memory.py`, one PC, loopback, SQLite. Each connection stops one byte short and is read after 45 s. Server memory, before the change and after:

  | Scenario | Before | After |
  |---|---|---|
  | 32 sign-ins of 16 MiB, no credential | +537 MiB, no answer | +5 MiB, all 413 |
  | 32 job submissions of 16 MiB, no credential | +522 MiB, no answer | +5 MiB, all 413 |
  | 64 signed-in chunk uploads of 8 MiB | +542 MiB, held | peak +278 MiB, then +15: 32 got 408, 32 got 503 |
  | 600 connections that send nothing | +39 MiB, never closed | +40 MiB, all closed |

- **Fixed on the way:** an oversized body with no declared length was answered 400, not 413.
- **Found by measuring, fixed:** the first version of the budget refused all 64 uploads when 32 fit, because a refused request kept its share until its answer was delivered.
- **[tested]** Full suite: 2445 passed, 30 skipped, 6 failed. The 6 were the two-agent job tests: the agents refused work because other programs had this PC above the 50% CPU threshold. Re-run of `tests/e2e`, now against a server with these connection limits and with the CPU thresholds raised for that run only: 18 passed, 1 skipped. After the budget fix, which came later, the test files touching large bodies and serving: 302 passed, 5 skipped.
- **[not verified]** a real LAN, PostgreSQL with these limits, the installed Windows service and MSI, Linux.
- **Still open (T66):** clients without a credential can still fill the 256 MiB budget through the large routes; parsing a large hostile JSON body costs several times its size before authentication; there is no send timeout; TLS handshakes in progress count toward neither connection limit; 16 or more addresses can fill the connection limit. The next step is to check credentials before reading a large body.

## 2026-12-04: UDCS Server MSI built, not yet installed

Branch `feature/udcs-web-interfaces`. One MSI installs the controller, portal and console as three Windows services; guide: [docs/deployment/windows-server.md](docs/deployment/windows-server.md).

- **[implemented, tested]** loopback-only first-admin setup (controller + console `/setup`), the `udcs-server` package (TLS, settings, idempotent configure and remove, service host, `renew-tls`), the self-contained payload, and the WiX source with rollback.
- **[tested, built]** `dist/udcs-server-0.1.0-x64.msi`. The inspection script starts every installer command against the payload with empty and real values; all pass.
- **[not verified]** an install on a real PC: services, ports, Root-store import, setup page, agent enrolment, upgrade, uninstall. It needs the founder's approval (it changes services, the firewall and the trust store).

## 2026-11-28: the original acceptance machine is retired

**Verified fact (founder, 2026-11-28):** the original acceptance machine no longer exists. That was the i5-6500 with a GT 730, Windows 11 Pro Education build 22000, the UDCSAgent service installed, and the Pass 1 evidence recorded on it.

The only machine is now this PC: Windows 11 **Home Single Language** build **26300**, i5-14400F, 32 GB, GeForce **RTX 3060**, UDCSAgent **not installed**.

**Consequences:**
- **M1.5 pass 2 can never be recorded against the existing pass 1.** `m15_service_acceptance.ps1 -AfterReboot` refuses to record anything except on the pass-1 machine, by design. M1.5 needs a fresh pass 1 and pass 2 on whichever machine is designated next (decision D-6).
- **Existing evidence stays as recorded:** `docs/acceptance/data/m15-service-acceptance.json` and `m2-isolation-service.json`, the 2026-11-22 ADR 0001 gate 1 pass. They are now the record of a retired machine. Nothing in them was changed.
- **Every "[measured] on the dev PC (GT 730, build 22000)" claim in the docs is historical** and can no longer be re-checked. This covers ADR 0001, the architecture README, `node-operating-model.md` and the M1.5 report. Kepler/CUDA 11 behaviour (the GT 730, CC 3.5) can no longer be tested.
- **ADR 0004 open item 1 (build 22000) cannot be measured.** It is retargeted to "a second machine, ideally a real lab image", which is ADR 0001 gate 2 anyway. The build 22000 runbook and bundle become generic (`RUNBOOK-other-machine.md`).
- **Representativeness limits of this PC:**
  - **Home edition:** lab images are Pro, Education or Enterprise, often domain-joined and under Deep Freeze.
  - **A modern GPU**, an RTX 3060 (CC 8.6), which is not the oldest hardware a lab may have.
  - **Build 26300**, which is ≥ 26100. MXC's ProcessContainer therefore may be usable here (ADR 0001 rejected it only for build 22000). Unmeasured.

## Summary

| Milestone | State |
|---|---|
| M1: Working Foundation | **Met**, verified live over TLS on one Windows 11 PC. The "no terminal" gap is now covered by the M1.5 service, which is not yet verified as a service. |
| M1.5: Background Service & Local Resource Protection | **Implemented. Tested without admin rights. NOT accepted.** Six acceptance gates are still open (see below). Report: [docs/acceptance/milestone-1.5.md](docs/acceptance/milestone-1.5.md) |
| M2a: Distributed execution pipeline (catalog workloads only) | **Implemented and tested** on one PC with two agent instances: controller → scheduler → agent → Job Object workload → telemetry → verified result, plus recovery. See [execution-pipeline.md](docs/architecture/execution-pipeline.md) |
| M2b: Isolation for workloads (D-3) | **Decided: [ADR 0001](docs/decisions/0001-workload-isolation.md). Native AppContainer backend implemented and tested; the catalog runs inside it where a node verifies it.** **Service-path gate passed** (2026-11-22, SYSTEM in session 0). User code is still **disabled**: ADR gate 2 (review of what ALL APPLICATION PACKAGES exposes on a lab image) is open |
| ADR 0001 gate 3: user-code packaging and delivery | **Implemented, tested and security-reviewed** ([ADR 0002](docs/decisions/0002-user-code-packaging.md)). Manifest, validator, CAS, resumable chunked transfer, node staging and outputs work end to end **without executing anything**. All 11 review findings are fixed and regression-tested. Execution is still disabled by two switches |
| Researcher submission client (`udcs`) | **Implemented and tested; execution still disabled.** Create or select a project, declare its entry point and dependencies (approved environments only), attach datasets, validate, upload, submit, monitor and fetch verified results. The disabled path is honest: it registers the package, creates no job and exits 3. Review: 27 findings fixed. [Guide](docs/guides/researcher-client.md) |
| M6: Parallel and distributed jobs ([ADR 0005](docs/decisions/0005-parallel-and-distributed-jobs.md), branch `feature/udcs-m6-parallel-jobs`) | **M6a task arrays: implemented, tested** (two-agent e2e). **M6b gangs (all-or-nothing, same GPU model) plus per-owner fairness: implemented, tested on SQLite;** PostgreSQL locking is reasoned only. **M6c per-job, peers-only network access: implemented, two security audits, OFF** (`GANG_NETWORK_ENABLED = False`). Founder-run experiments on 262cc47030b1 show package-scoped firewall rules bind to UDCS's LPAC sandboxes (run 4). The DNS residual is accepted for now. **M6d DDP example:** works locally (2 ranks in sync, checkpoint and resume). Windows needs Gloo plus a CPU all-reduce hook. **Not done:** the roadmap acceptance (a measured multi-PC speedup) needs a second machine; publishing the 4.2 GB torch environment needs `max_file_bytes` raised and is untested at that size |
| M7 (part): Windows MSI installer for lab PCs | **Implemented and founder-run checked on 262cc47030b1 (2026-12-02): PASS** ([evidence](docs/acceptance/data/machines/262cc47030b1/msi-install-check-3.json), MSI SHA-256 `ba86208e…`). It installed over an existing script install, uninstalled (identity kept), reinstalled, and every step was registered with Windows. A wizard asks for the controller URL and lab key; a silent `msiexec /qn` install takes properties. Two earlier runs failed in the first custom action and rolled back cleanly; both are kept as history, and `tools/inspect_msi.ps1` now starts every custom action command the way Windows Installer does. **Not yet checked:** enrollment through the MSI (needs a reachable controller), an upgrade between two MSI versions, a domain-joined lab image, code signing (the MSI is unsigned) |
| Package execution pipeline ([ADR 0003](docs/decisions/0003-package-execution.md)) | **Implemented and tested end to end on one PC, disabled by default.** Researcher CLI → HTTPS controller → eligibility-checked scheduling → Windows agent → AppContainer + Job Object → chunked upload → verified `udcs fetch` passes for real (`tests/e2e/test_package_execution_e2e.py`). Three switches are off in every shipped default: controller flag, agent constant, per-node admin flag. **Blocked for real use** on M1.5 pass 2, ADR 0001 gate 2 and an operator procedure |

## Status legend

| Label | Meaning |
|---|---|
| **tested** | Implemented, with automated tests that pass on this checkout |
| **verified live** | Also exercised by hand on real hardware |
| **implemented, unverified** | Code exists, but the path that matters has not run |
| **pending** | Not done |

## Component status

### Control plane (M1, with the M1.5 extensions)

| Component | State | Evidence |
|---|---|---|
| uv workspace (shared / controller / agent), pinned `uv.lock` | tested | `uv sync`; the whole suite |
| Controller config, app factory, health and readiness | tested | `test_auth.py` |
| DB models plus Alembic migration `0001` | tested on SQLite | migrations ≡ models check; downgrade and upgrade round-trip |
| Migration `0002`: lab keys, pending state, rotation | tested on SQLite | `test_schema_and_units.py`; the PostgreSQL DDL was checked only by offline rendering |
| **PostgreSQL path** | **tested in CI (PostgreSQL 16)** | Run [44985979000](https://github.com/Yash-200608/UDCS/actions/runs/44985979000): a clean database, then `udcs-controller migrate`, reaching head `0002`; models match the migrations; **57/57** shared and controller tests passed with `UDCS_REQUIRE_POSTGRES=1`. Earlier runs: 44984896914 never reached PostgreSQL (Windows-only agent tests crashed collection on Linux), and 44985672167 got to 56/57 (the audit ordering bug, now fixed) |
| Migration 0002 data logic (real M1 rows, up and down) | tested on SQLite | `test_migration_data.py`. It found a **bug in the 0002 downgrade**: on SQLite the batch rebuild of `nodes` triggered `ON DELETE SET NULL` and erased the token→node links. Fixed |
| User auth: Argon2id, opaque sessions, rate limit, RBAC | tested | `test_auth.py` |
| Admin user management | tested | `test_auth.py` |
| Lab enrollment keys (expiry, use limit, revoke, atomic claim) | tested | `test_enrollment_identity.py` |
| Pending approval of new nodes | tested | `test_enrollment_identity.py` |
| Two-phase node credential rotation | tested | `test_enrollment_identity.py` |
| Heartbeat (protocol v2), telemetry, online/offline | tested, verified live (M1 protocol) | `test_nodes.py`, e2e |
| Controller-supplied protection policy (can only tighten) | tested | `shared/tests`, `test_governor_logic.py` |
| Student-facing resource summary (no node identities) | tested | `test_nodes.py` |
| Append-only audit log | tested | `test_nodes.py`, `test_auth.py` |
| Prometheus `/metrics` | pending | — |

### Node agent

| Component | State | Evidence |
|---|---|---|
| Hardware and NVIDIA discovery (NVML) | tested, verified live (GT 730) | `test_discovery.py` |
| HTTPS client: TLS ≥ 1.2, CA pinning, back-off, revocation stop | tested | `test_client.py`, `test_runner.py`, e2e |
| DPAPI credential at rest | tested on Windows | `test_config_and_credentials.py` |
| Governor: 1 s loop, smoothed signals, enter/exit thresholds, time hysteresis, fail-safe rules | tested | `test_governor_logic.py` |
| Usage split (total / UDCS / non-UDCS) and coarse presence states | tested | `test_governor_logic.py`, benchmarks |
| Per-class protection: CPU cap, memory freeze/pause/evict, disk pause, GPU pause | tested (real Job Objects) | `test_workloads_windows.py`, B1/B2 benchmarks |
| Synthetic workloads with checkpoint and resume | tested | `test_workloads_windows.py` |
| Local protection while the controller is unreachable; fail-closed no-work state | tested | `tests/e2e/test_agent_app.py` |
| Hardened per-session helper pipe | tested as a normal user | `test_governor_logic.py` |
| Data-directory ACL check | tested | `test_governor_logic.py` |
| **Windows service host (pywin32)** | **implemented, unverified as a service** | needs `m15_service_acceptance.ps1` elevated |
| **Installer / uninstaller (ACL hardening, recovery, delayed auto-start)** | **implemented, unverified** | the same script |
| **Session helper autostart at logon** | **implemented, unverified** | the same script |
| GPU diagnostic E1 (service vs child worker vs session worker) | tested in the user session only | session 0 is pending |
| Native session helper (D-2) | pending, decision open | — |

### Execution pipeline (M2a, 2026-11-22)

| Component | State | Evidence |
|---|---|---|
| Job contracts (catalog spec, sync request and response, result checksum) | tested | `udcs_shared/jobs.py`; controller and agent tests |
| `jobs` and `job_logs` tables, migration `0003` | tested on SQLite and PostgreSQL 16 (CI) | schema-matches-models check, migration round trip |
| Job API: submit, list, get, cancel, logs, result; per-user limit; admin-only priority; node placement hidden from users | tested | `controller/tests/test_jobs.py` (13) |
| Pull scheduler: offer-constrained kinds, slots and memory; GPU only on GPU-inventory nodes; GPU-first on GPU nodes; per-user fair share | tested | `test_jobs.py` |
| **Concurrent claims and updates (PostgreSQL)**: `FOR UPDATE SKIP LOCKED` candidates, conditional claim, row locks on report, reap and cancel | **tested under genuine concurrency in CI** | `test_jobs_concurrency.py`: independent sessions released by a barrier; 2 agents → 1 job, 8 agents → 6 jobs, report vs reaper; 150/150 over 50 rounds. A mutation probe with both claim guards removed failed 10/15 |
| **Checkpoint migration**: central versioned store; atomic, hash-checked and validated uploads; fenced upload and download; resume on another node before the workload starts; stale and corrupt versions rejected; checkpoints dropped on finish or failure | **tested** | `test_jobs.py` (5 new), `test_job_sync.py` (7 new), e2e: the job resumes on a second node after the first node *and its disk* are gone, with a verified result |
| Leases, requeue, fencing (stale attempt or wrong node), restart grace, failure and requeue limits, lost assignments | tested (3 of 4 key mutations killed; the claim-guard mutation survives) | `test_jobs.py` |
| Result verification (Σ i² checksum, checkpointed with progress) | tested | unit and e2e. It detects lost or repeated units, **not** a dishonest node (T26) |
| Agent `JobSync`: capacity offer from the governor envelope, reports, log cursors, persist-before-create, reassignment keeps progress, cancel/ack purge, orphan cleanup | tested | `node_agent/tests/test_job_sync.py` (15) |
| Workload manager: thread-safe snapshots, ordered request queue, purge with exit-wait and retry, cumulative CPU per workload | tested (real Job Objects) | `test_workloads_windows.py` |
| **End to end**: 4 jobs over 2 real agents, all verified, spread over both nodes; cancel purges the node; agent restart resumes the same attempt from its checkpoint; a lost node's job is requeued by lease and finished on the other node | **tested** on one PC | `tests/e2e/test_job_pipeline.py` (4, about 5 min) |
| Pipeline under the real Windows service (SYSTEM, session 0) | partly verified: the service manages and recovers workloads, and isolated launches work from it; a full controller-driven job through the installed service has not been run (this install is not enrolled) | `m15-service-acceptance.json`, `m2-isolation-service.json` |
| Separate physical machines, real power-off, clock skew | **unverified** | — |
| Checkpoint migration between nodes; preemption; predictive availability; quotas beyond the per-user limit | pending | — |
| User-supplied code | **disabled**: the isolation backend exists, and the gate (service-path acceptance, ALL APPLICATION PACKAGES review, packaging design) is open | ADR 0001 |

Test run, 2026-11-22 (local, Windows 11): **204 passed and 15 skipped** (the PostgreSQL race tests skip on SQLite), and ruff is clean.
- **Intermittent failures.** In an earlier full run, `test_memory_class_is_paused_while_a_student_is_active` and the e2e cancel test each failed once. Neither reproduced in isolated reruns (3×) or in the next full run.
- **Cause.** Not identified. The suspicion is timing under load, because both wait on real process start and stop. Treat them as **known flaky** until explained.

CI on the feature branch, run 44990049659:
- **PostgreSQL:** 70/70, which includes migration 0003 and every job scheduler test.
- **Windows:** 190 passed and 1 failed. The e2e cancel test waited 60 s for a job to start, but a fresh agent's deliberate start-up caution (≥ 30 s of calm, restarted by noise) took longer on the runner. The waits now allow for it, and the next run, [44990617979](https://github.com/Yash-200608/UDCS/actions/runs/44990617979), is **all green**: lint; PostgreSQL 70/70; Windows 191 passed, 1 skipped (no NVIDIA driver), including the 4 e2e pipeline tests.

Bugs found and fixed while building it:
- **CPU time was lost for short jobs:** they finished between syncs, so the manager now keeps cumulative CPU per workload.
- **Cancelled workload directories survived:** Windows would not delete a just-terminated process's working directory, so the manager now waits for the exit and retries the purge.

### Concurrency hardening and checkpoint migration (2026-11-22)

**Races fixed** (found by analysing the code while writing the race tests; the tests then confirmed the fixes):
- **Lost updates:** a node's report and another node's lease reaper or a user's cancel could overwrite each other, for example requeuing a job that had just succeeded. Every read-modify-write now locks the job row.
- **Possible claimer deadlock:** syncs sort candidates differently, so two claimers could lock rows in different orders. Candidates are now locked `SKIP LOCKED`, so claimers never wait on each other.

**First race-test failure:** the first CI run of the race tests failed in 5 rounds. The cause was a test bug, not a race: the drain loop did not report held jobs, so the controller correctly requeued them as lost. It is fixed, and the race-phase assertion had passed every time.

**What resumes now:** a requeued job resumes from its last uploaded checkpoint on any node. At most one upload interval of work is repeated (15 s by default).

**CI** [44994104218](https://github.com/Yash-200608/UDCS/actions/runs/44994104218):

| Job | Result |
|---|---|
| PostgreSQL migrate | a clean database reaches head `0004`; the models match |
| PostgreSQL tests | **90/90** |
| Race step | **150/150** (50 rounds × 3) |
| Windows | **203 passed, 16 skipped** (the race tests skip on SQLite; one GPU test needs a driver), including the checkpoint-migration e2e test |
| Lint | clean |

**Still open:**
- checkpoints over 1 MiB (chunked uploads) and object storage for big state;
- checkpoint history (only the latest version is kept);
- integrity for user workloads (D-3);
- forgery by a dishonest node (T26/T29).

### Workload isolation (D-3, 2026-11-22)

Decision: [ADR 0001](docs/decisions/0001-workload-isolation.md).

**MXC v1.1.0** (`wxc-exec.exe`) cannot run on this fleet's build 22000. Its ProcessContainer needs 24H2 (26100+), and v1.1.0 removed the legacy fallbacks. It is detected and reported per node, but not integrated.

**Chosen:** a native AppContainer backend in the agent.

| Component | State | Evidence |
|---|---|---|
| `winplat/appcontainer.py`: per-workload AppContainer profiles, restricted token (no privileges, Administrators deny-only), no network capability, process created suspended inside the existing Job Object, UI restrictions, ACL grants and revokes, profile listing | tested | `test_isolation_windows.py` (14) |
| `workloads/isolation.py`: adapter with a runtime capability SID, a minimal runtime copy (checked and repaired on every launch), per-workload grants (own workdir: modify; inputs: read/execute), crash traceback to `workload-error.txt`, per-agent scoped profile names, orphan sweep | tested | same |
| No fallback: required isolation missing, or launch failure → workload FAILED, nothing started | tested | same |
| Four catalog workloads (cpu, memory, disk, **gpu/CUDA**) completing inside AppContainer, with governor pause and Job Object accounting intact | tested on the GT 730 | same |
| Isolation self-test: 18 operations (allowed vs prohibited), token, environment, process-tree kill, each with an unsandboxed control | **passed as the interactive user** | `test_isolation_selftest_denies_every_prohibited_operation`; the `AgentApp` request-file path (`test_agent_app.py`) |
| Per-node capability detection reported in inventory (`isolation`: appcontainer, lpac, mxc, windows_sandbox, hyperv, wsl) | tested | `test_detection_reports_a_verified_appcontainer` |
| **Self-test from the installed service (LocalSystem, session 0)** | **PASSED** (2026-11-22): all 16 prohibited operations denied, each possible for the SYSTEM control, lsass included; token privilege-free; tree kill OK; CUDA OK inside | `docs/acceptance/data/m2-isolation-service.json` |
| LPAC (stricter) | not used: Python fails at start (0xC0000022) on build 22000 | detection reports it |

**Bugs found on the way:**
- `synthetic.py` passed an invalid 32-bit handle to `SetPriorityClass`. Windows ignored it on the host, so **background mode was never applied before**; inside AppContainer it crashed.
- The self-test's unsandboxed control wrote into the shared runtime, which would have broken every later isolated job on a node.
- `DeleteAppContainerProfile` reports success for unknown profiles. Leaks are now checked through the registry mapping and swept.
- **CI after the fixes** ([45009429033](https://github.com/Yash-200608/UDCS/actions/runs/45009429033)): Windows **217 passed** (isolation self-test, catalog in AppContainer, job pipeline in AppContainer) with an elevated-admin parent on build 26100; PostgreSQL 90/90 + 150/150 races; lint clean. The real service run followed and **passed** (see the isolation table).
- **Grants also name the agent's own user SID** (CI): otherwise an admin-parented workload could not write an admin-only workdir.
- **Found by CI, which is the closest thing to the service path run so far.** With an elevated-admin parent (and therefore almost certainly a LocalSystem one), the restricted token kept Administrators as owner and in its default DACL, so every AppContainer child failed with 0xC0000142. Fixed: owner and default DACL are now the user, SYSTEM and the package SID. Workloads also run on a private window station or desktop, never the student's. Verified on the runner with `tools/experiments/appcontainer_ci_probe.py`.

**Measured costs:**
- AppContainer process start is about 0.12 s for Python, and the detection launch takes about 0.6 s;
- the one-time grant on the interpreter directory takes 41.6 s per node.

### User-code packaging and delivery (ADR 0001 gate 3, 2026-11-22)

Decision: [ADR 0002](docs/decisions/0002-user-code-packaging.md). **Nothing executes:** controller `user_code_enabled = false` (checked at dispatch and on every node package endpoint) and agent `USER_CODE_ENABLED = False`.

| Component | State | Evidence |
|---|---|---|
| Versioned manifest (`udcs_shared.packages`): SHA-256 for every file, canonical digest, path rules (traversal, drives, UNC, ADS, device names, NFC, case-insensitive duplicates), kinds package/environment/dataset | tested | `test_packages.py` (parametrised attacks) |
| `PackagePolicy`: every limit configurable (`UDCS_PACKAGE_POLICY`) | tested | `test_policy_limits_are_configurable_not_hardcoded` |
| Controller CAS: chunked, resumable uploads with a SHA-256 per chunk, bounded zlib, full hash before naming, global storage dedup, no cross-user oracle, quotas, session sweep | tested | `test_packages.py` |
| Dependencies: exact pins only, from admin-approved wheel-only environments; Python version match; `.pth` refused | tested | `test_environment_and_dataset_rules`, `test_registration_checks_sizes_and_approvals` |
| Scheduling integration: package jobs only to nodes offering user code *and* only with the controller flag on; fenced node downloads | tested | end-to-end and kill-switch tests |
| Node: verified Range-resumable fetch into a CAS cache, per-attempt read-only staging re-hashing every byte, handle-based output collection into a private snapshot, junction- and hardlink-safe cleanup | tested (NTFS) | `test_packages_windows.py` (10) |
| Outputs: chunked node upload bounded per attempt, possession-checked manifest, owner download with Range | tested | `test_outputs_cannot_claim_another_users_blob` and others |
| Adversarial security review | **11 findings fixed** (1 high, 6 medium, 4 low); 13 of 13 fix mutations caught | ADR 0002 "Review findings" |

**Measured** (loopback TLS, one PC):
- upload 15.2 MiB/s; compressible data 0.117× on the wire;
- download with verification 94.6 MiB/s;
- resume re-sends exactly the missing bytes (upload and download);
- 200 small files at 13.5 files/s (**weak**: per-file round trips);
- staging 200 files in 0.48 s;
- storage overhead: blob store 192.39 MiB for 192.78 MiB logical, about 111 B of manifest per file, database 0.42 MiB.

**Not done:** unreferenced-blob GC and a periodic sweep; per-node admin eligibility for user code; node Python-version matching in the scheduler; per-group dataset access; a batch upload endpoint; a standalone client; attestation against a dishonest node (T26).

### Researcher client (`udcs`, 2026-11-23)

Design and review: [ADR 0002, "Researcher client"](docs/decisions/0002-user-code-packaging.md). Guide: [docs/guides/researcher-client.md](docs/guides/researcher-client.md).

| Component | State | Evidence |
|---|---|---|
| `udcs` CLI: login/logout/whoami, init, check, push, submit, env list/show/use, dataset list/add/push, jobs/status/watch/logs/cancel, fetch | tested in-process against the real controller | `client/tests/` (83) |
| Over real TLS: certificate verification, stored session (DPAPI user scope), disabled submit, catalog job | tested | `tests/e2e/test_researcher_client_tls.py` |
| Hostile project directory (secrets, venvs, links, junctions, unsafe names) and hostile controller (traversal, clashes, wrong bytes, redirects, escape sequences) | tested | `test_client_hostile_*.py` |
| Controller additions: approved-package listing, `/deployment`, `JobOut.package`, log cursor | tested | `controller/tests/test_packages.py` |
| Transfer, DPAPI and URL code moved from the agent to `udcs_shared` | tested; agent suite unchanged | `shared/tests/test_dpapi.py` |
| Package job end to end (real agent executes, outputs fetched) | **not possible yet**: execution disabled | skipped `test_package_job_end_to_end` |

### Package execution pipeline (ADR 0003, 2026-11-27)

Tested on Windows 11 build 26300 (a different PC from the earlier milestones), as the interactive user, not elevated.

**Tested:**

| Component | Evidence |
|---|---|
| Package job contract: no units or checksum; `PackageRunLimits`, `PackageResult` (exit code + output digest), `FailureKind`, `staging`/`uploading` states; catalog jobs unchanged | `controller/tests/test_packages.py`, `test_jobs.py` |
| Scheduling refuses, before the claim: nodes not admin-eligible, without a verified AppContainer, with the wrong Python, or (with an environment) the wrong platform or an unapproved environment | `test_incompatible_nodes_never_receive_package_jobs`, `test_environment_platform_and_approval_are_matched` |
| Admin eligibility endpoint: `MANAGE_NODES` only, audited with a reason | `test_node_eligibility_is_admin_only_and_audited` |
| Stale attempts cannot publish (uploads, output report, result); cancel during upload stops publication; a result must name this attempt's outputs | `test_a_stale_attempt_cannot_publish_*`, `test_cancel_during_result_upload_*`, `test_a_result_must_name_*` |
| Workload failures final, infrastructure failures retried; non-zero exit recorded | `test_workload_failures_are_final_*` |
| Agent: offer only when enabled AND AppContainer verified; refuse otherwise; substituted manifest, corrupted blob or Python mismatch refused before staging; phases, upload, result digest, cleanup, reassignment, opaque checkpoints up and down | `node_agent/tests/test_package_sync.py` (17) |
| Real AppContainer runs: outputs, log capture, exit codes and crashes as results; a hostile package denied the node credential, another job's files, the data dir, the user profile, writes to source/config/outside `out/`, and loopback network; a surviving child killed; junction/hard-link planting refused; runtime, storage and memory limits; output limits; reserved log name; import from an approved environment, read-only | `node_agent/tests/test_package_runs_windows.py` (10) |
| **Full path**, researcher CLI → HTTPS → scheduler → `AgentApp` → AppContainer → upload → `udcs fetch`, plus cancel mid-run with cleanup | `tests/e2e/test_package_execution_e2e.py` (2) |
| Mutation check: 14 guards removed one at a time, 14 caught | ADR 0003 |

**Bug found by the tests:** the storage limit never fired, because NTFS directory listings report stale sizes for files still being written. Sizes are now read from the files themselves.

**Untested:**
- packages under the installed service (LocalSystem, session 0);
- GPU frameworks inside AppContainer;
- two live agents with node loss for packages (covered at controller and agent level only);
- PostgreSQL for the new migration (CI will run it).

**Full-suite result on this PC:** 418 passed, 19 skipped, 4 failed. All 4 failures are e2e tests whose agents never left `constrained`: the governor protecting a busy machine.
- Three are catalog tests in `test_job_pipeline.py`; one is the package cancel test, which passed when run alone.
- Running two of the catalog tests on the **unmodified previous commit**, in a separate worktree, under the same conditions failed the same way (2 of 2).
- So they are environmental (local protection working as designed), not a regression. They are the same intermittent tests the M2a review lists.
- CI runs them on a quiet runner.

**Blocked (by design):** enabling execution anywhere real needs M1.5 pass 2, ADR 0001 gate 2 (lab-image exposure audit) and an operator procedure for the per-node flag. The node's AppContainer claim is self-reported, so the admin flag is the control that counts.

### Acceptance readiness (2026-11-27)

**1. Audit of ADR 0003 against the code.** Six findings, all fixed with tests:

| # | Finding | Fix | Evidence |
|---|---|---|---|
| A1 | Revoking eligibility, losing the AppContainer capability or switching the controller flag off did not stop package jobs already assigned; the node could keep downloading and uploading | One rule, `user_code_unfit()`, applied by the scheduler, the sync (requeue + cancel) and every node package endpoint (409) | `test_revocation_and_reimaging_stop_running_package_jobs`, `test_switching_the_controller_flag_off_stops_running_package_jobs` |
| A2 | A previous attempt's output manifest survived a requeue, so a later attempt with no outputs appeared to have them | Outputs and exit code are cleared on requeue | `test_a_requeue_clears_the_previous_attempts_outputs` |
| A3 | Reimaging a node kept its eligibility | Eligibility is bound to the audited OS image; a different image in the inventory suspends it (audited, actor `system`) | the revocation test above |
| A4 | Eligibility could be granted without evidence, to a node that is not ACTIVE or has no verified AppContainer | A grant needs ACTIVE, a verified AppContainer, and a passing, recent, SYSTEM-context exposure audit of the current image; refusals are audited | `test_node_eligibility_follows_the_operator_procedure`, `test_grant_needs_*` |
| A5 | A future-dated audit report would pass the age check forever | Reports more than 10 minutes in the future are refused | same test |
| A6 | **Measured:** a sandbox launched by an agent running as the interactive user can stop that user's 11 per-user services and open the student's `WinSta0\Default` desktop | The agent offers user code only when it runs as LocalSystem | `test_an_interactive_agent_never_offers_user_code` |

**Mutation check:** removed 15 of the new guards one at a time; all 15 were caught, after three weak tests were strengthened (image match and ACTIVE on grant, and a stale image grant at run time).

**Also verified:**
- cancellation kills a package's child processes, not just its main process (`test_cancelling_a_run_kills_its_whole_process_tree`);
- the earlier tests for stale attempts, output ownership and credential isolation still pass.

**2. AppContainer exposure audit.** Implemented:
- the probe, `diagnostics/exposure_probe.py`, runs inside a real UDCS AppContainer;
- the host side, `diagnostics/exposure_audit.py`, builds its plan;
- the shared verdict is `udcs_shared/exposure.py`, which the controller re-applies;
- the command is `udcs-agent audit-exposure`.

What it records: filesystem (list and add-file rights), registry (read, set-value and create-subkey rights), every process (six access rights), every named pipe, global named objects, every listening TCP port plus external endpoints and DNS, every service (five rights), the window station and desktop, the clipboard, and the token. It modifies nothing; write access is tested by opening a handle with the right.

The probe's first runs on this PC found three false positives in the probe itself, all fixed:
- predefined registry roots return their handle without an access check;
- the sandbox's own `conhost.exe` looked like a controllable foreign process;
- `HKLM\SAM` is world-readable by design; the secrets are in `SAM\SAM`.

**Measured on this development PC** (Windows 11 build 26300, as the interactive standard user, *not* a lab image and *not* the service context); summary in `docs/acceptance/data/m3-exposure-audit-devpc-user-context.json`:
- reachable: 118 directories listable, 6,221 registry keys readable, 10 named pipes connectable, 8 global objects openable, 34 services startable, 40 services queryable;
- none of these: filesystem or registry write, sensitive data readable, process control, network.
- **12 violations, all caused by the interactive context:** stop rights on 11 per-user services, and the student's desktop (hence A6).

**Also measured, in CI** (GitHub `windows-latest` runner, run 46034655858): a UDCS AppContainer could **read the autologon password** in `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\DefaultPassword`. That image stores the password in plain text, and the key is readable by AppContainers.
- The audit flagged it as a violation, so that image could never be made eligible.
- Lab PCs often use autologon, so this is a concrete reason the gate exists.
- **Fix for lab images:** configure autologon so the password is not in that value (for example Sysinternals Autologon, which keeps it as an LSA secret), then re-audit.

**3. Operator procedure.** [docs/operations/node-eligibility.md](docs/operations/node-eligibility.md).
- It is enforced by the controller (migration 0007: `node_exposure_audits`, and the eligibility bound to an image and audit).
- It is operated with `udcs admin nodes | audit-upload | audits | user-code allow|revoke`.
- Tested end to end against the real controller (`client/tests/test_client_admin.py`).

**4. Original-machine acceptance, prepared, not run:**

| Script | What it does | Status |
|---|---|---|
| `tools/acceptance/m3_preflight.ps1` | Read-only readiness check: same machine as pass 1 (build and GPU), rebooted since, service present and LocalSystem, installed agent version, repository environment, OneDrive online-only files | run here: correctly reports this is *not* the pass-1 machine and no service is installed |
| `tools/acceptance/m15_service_acceptance.ps1 -AfterReboot` | M1.5 pass 2 | now refuses to record anything unless it is on the pass-1 machine and that machine rebooted since; still read-only. Since 2026-11-28, both passes read and write only `docs/acceptance/data/machines/<label>/` (see D-6) |
| `tools/acceptance/m2_isolation_service_acceptance.ps1` | Service-path isolation self-test (unchanged) | ready |
| `tools/acceptance/m3_exposure_audit.ps1 -AsSystem -Staging <dir>` | The exposure audit as LocalSystem through a temporary scheduled task. It runs a hashed copy of a `package_agent.py` staging folder inside a new, admin-owned folder that only SYSTEM and Administrators can access (the installed service is not upgraded, stopped or reconfigured) | hardened after a security inspection (below); **the elevated run is untested** |

**Security inspection of the SYSTEM path (2026-11-28), and fixes:**

The previous `-AsSystem` design was unsafe and was never run. It had two flaws:
- **Code a normal user can write, run as SYSTEM.** It ran the repository's `.venv` (`python.exe`, `site-packages` and `.pth` files), the base interpreter in the user profile, and editable sources. All of these are full-control for the unelevated user. Because that account is a split-token admin, any medium-integrity process could have planted code to run as SYSTEM.
- **A user-creatable working folder.** It worked in `%ProgramData%\UDCS\exposure-audit`, where `BUILTIN\Users` may create folders. A standard user could create it first and plant junctions. SYSTEM's `rmtree`, `SetNamedSecurityInfo` grants, the runner file and the log writes could then be redirected.

Fixes:
- The script never runs repository or venv code while elevated, and only a hashed copy of the package runs as SYSTEM.
- The working folder gets a random name and is created with a protected DACL (Administrators as owner; only SYSTEM and Administrators have access).
- Reparse points are refused in the folder's path and in the copied files.
- Results are written only as new files (`CreateNew`) and never through a reparse point.
- Python runs with `-I -B`.
- The folder is deleted with `rd /s /q`, which doesn't follow junctions. (Windows PowerShell 5.1's `Remove-Item -Recurse` can follow them.)
- A result counts as evidence only if four cross-checks pass: the audit reports LocalSystem in session 0, the task ran as SYSTEM, the exit code is 0 or 1, and the manifest is unchanged.

Verified unelevated:
- 9 helper checks: junction detection, refusal to write through junctions or over existing files, manifest stability and change detection, and `rd` not following a junction.
- A full rehearsal from the snapshot as the current user: 1,692 files, manifest unchanged, same 12 violations, cleanup complete.
- Unelevated `-AsSystem` refuses.

**First real `-AsSystem` run (dev PC, image `11|10.0.26300`, build 26300.10075, 2026-11-28; run by the founder from an elevated PowerShell):**
- Protected folder created and verified. Snapshot of 1,692 files, manifest unchanged after the run.
- All 4 cross-checks passed. The probe ran in an AppContainer at low integrity with only `SeChangeNotifyPrivilege`; no errors, no truncation.
- Task and folder removed afterwards (verified empty).
- **Result: 11 violations, not eligible.** Every violation is a *per-user* service instance (`*_23d828`: BcastDVRUserService, WpnUserService, UnistoreSvc, UserDataSvc and 7 more) that the sandbox can open with `SERVICE_STOP`.
  - The DACL (`sc sdshow`) grants `ALL APPLICATION PACKAGES` `RPWP` (start and stop).
  - Correction to an earlier claim: the run did **not** use LPAC. Workloads were launched as standard AppContainers (ADR 0001), which honour `ALL APPLICATION PACKAGES` grants, so the open is expected. The probe does not try to actually stop a service.
  - **Fixed:** workloads now run under LPAC plus `registryRead`.
    - **Experiment:** under LPAC alone, Python dies with `0xC0000022`. With `registryRead`, Python starts and `OpenSCManager` is denied.
    - **Interactive-user audit, before → after:** 12 → 1 violations. The remaining one is `WinSta0\Default`, which is absent in session 0.
    - **Isolation self-test:** passes, and CUDA still initialises in the sandbox.
    - **Side effect:** under LPAC, `LookupPrivilegeNameW` fails, so privilege names now come from fixed LUIDs.
    - **LocalSystem re-run (2026-11-28, commit 644d18f, founder-run):**
      - All four cross-checks passed. The identity reads `NT AUTHORITY\SYSTEM`, with no host or user names in the summary.
      - Service findings are gone and one pipe remains; the summary reported **no violations**.
- **That was a FALSE PASS, found while reviewing the reachable items.**
  - **What the sandbox could read:** keys in the signed-in student's own hive (`HKU\S-1-5-21-…-1001\Software`, `\Environment`, `\Control Panel`, and 500 keys of the `_Classes` hive).
  - **Why the audit missed it:** the sensitivity rule `HKU\S-1-5-21` was matched as a path component, but a user hive is `HKU\S-1-5-21-<domain>-<rid>`, so it never matched. Every earlier run, standard AppContainer included, had the same blind spot.
  - **Why it is readable:** Windows grants `ReadKey` on every user's `HKCU\Software` and `HKCU\Environment` (inherited down to, for example, `Explorer\RecentDocs`) to both ALL APPLICATION PACKAGES and the `registryRead` capability SID. The normal half of the access check passes because the sandbox token's user is SYSTEM.
  - **Fixes:**
    - the probe rule is now a SID prefix;
    - the shared verdict, which the controller uses to re-judge uploads, classifies `HKU\S-1-5-21-*`, `HKLM\SAM\SAM` and `HKLM\SECURITY` from the target itself instead of trusting the probe's flag;
    - a pinned unit test covers it.
  - **Re-judged:** 506 violations.
  - **Evidence folder:** the false-pass summary was removed from `docs/acceptance/data`.
  - **Open, needs a design decision:** no AppContainer configuration fixes this, because the exposure comes from SYSTEM being the token user. See "Decisions awaiting the founder".
  - The same 11 appear in the interactive-user run. The user run's 12th finding, `WinSta0\Default`, is absent in session 0 as expected.
  - Impact: user code could stop services of the logged-on student, which breaks the "students have priority" rule. This looks like a property of the Windows 11 image, not of this PC; mitigation is undecided.
- **Two bugs found by this run, fixed:**
  - For LocalSystem, `USERNAME` is `HOSTNAME$`, so the summary recorded the host name.
  - The report's `runner` read `HOSTNAME$ (elevated)`, which fails `grant_user_code`'s `"SYSTEM" in runner` check, so even a passing SYSTEM audit could never have been granted.

  The identity now comes from the token SID (`NT AUTHORITY\SYSTEM (session 0)`). That run's summary was kept out of the repository because it contains the host name. The evidence test now rejects a `$`-suffixed identity.
- Still unverified: task self-deletion after a force-killed console, and the stale-folder sweep.
- Weakness: the controller's runner check is a string match on a self-reported field. It is an operator attestation, not proof.

**Remaining trust assumption:** the staging folder is user-built, so the copy is only as trustworthy as that folder at copy time.

**Same class, not fixed:** `m15` pass 1 runs `uv run python tools/package_agent.py` while elevated.

**5. Diagnostic dry run on a development PC (build 26300, standard user, no service):**

Diagnostics are kept apart from evidence. `udcs_agent.diagnostics.context` labels every result with the machine (a hash of its name), the image and the execution identity. A result counts as `evidence` only in the LocalSystem session-0 context. Diagnostics are written to `%LOCALAPPDATA%\UDCS\diagnostics`, never to `docs/acceptance/data`. `tests/test_acceptance_evidence.py` fails if a diagnostic lands there.

Script guards:
- `m15` pass 1 refuses to run when UDCSAgent is already installed. It also refuses when pass-1 evidence exists, unless `-ReplaceEvidence` is given, which keeps a backup of the old report.
- `m2` writes a non-SYSTEM result as a diagnostic only. `-Diagnostic` runs the self-test as the current user.
- The scheduled task in `m3 -AsSystem` is swept first and removed in `finally`. If the console is killed, the task expires and deletes itself within 45 minutes, and the audit is stopped after 30.
- No script elevates itself.

| Run (this PC, not elevated) | Result (diagnostic only) |
|---|---|
| `m3_preflight.ps1` | exit 3, NOT READY. Mismatches: not elevated, build 26300 vs 22000, GPUs differ, no reboot of the pass-1 machine, service not installed. (Fixed during the run: the reboot check passed on a *different* machine because its boot time was later; it now requires the same machine.) |
| `m2_isolation_service_acceptance.ps1 -Diagnostic` | interactive-user context: all 21 checks and the process-tree kill passed; the temporary HKCU key was removed |
| `m3_exposure_audit.ps1` (user) | interactive-user context, image `11\|10.0.26300`: 12 violations, the same as before; no task created |
| not run (need elevation) | `m15` pass 1 and pass 2, `m2` service path, `m3 -AsSystem` |

**Finding:** this user profile holds 14 `udcs.*` AppContainer profiles left by earlier development and test runs. These runs did not add to them, and the source of the leak has not been investigated.

**Test evidence:**

| Run | Result |
|---|---|
| Local suite without e2e, after the dry-run changes | 421 passed, 18 skipped |
| Local full suite (this PC) | 432 passed, 19 skipped, 2 failed: the known intermittent catalog e2e tests |
| CI run 46036973142, commit `dd7063e` | green on its second re-run: Windows full suite, PostgreSQL including migrations 0006 and 0007, lint |

**Tech debt: the catalog e2e tests are intermittent.** `tests/e2e/test_job_pipeline.py` failed in 2 of 3 CI attempts on identical code, a different test each time.
- The symptom is the in-process TLS controller not answering within the test client's timeout ("Server disconnected", `ReadTimeout`) under runner load.
- The same tests failed on the unmodified previous commit on this PC.
- They need their own investigation: a separate controller process, and longer client timeouts.

**M1.5 open issues on machine 262cc47030b1, tracked separately (2026-11-28).** Each one is its own item; none needs another reboot of the acceptance PC unless it says so.
- **I-1, E1 child workers on a build with the probe fix:** `tools/acceptance/m15_e1_recheck.ps1` replaces only `gpu_probe.py` in the installed agent and runs E1 alone, recording `machines/262cc47030b1/m15-e1-recheck-cd02387.json`. No reboot, no reinstall. **Closed 2026-11-28 (founder-run): `e1_used_arrangements_ok` PASS.** The service process (context 148 ms) and its child worker (72 ms) both run CUDA on the RTX 3060 as `NT AUTHORITY\SYSTEM`, and so does the SYSTEM session worker; kernels are around 20 ms. The same service process ran throughout (pid unchanged, no restart). The user-session worker fails as before (excluded by design). The installed agent is now c5dd16f plus the cd02387 `gpu_probe.py`.
- **I-2, service RSS near its limit:** 79.5 and 79.1 MiB against 80 MiB in both pass-1 runs, versus 55.6 MiB on the retired machine with older code. **Root cause found (2026-11-28, [report](docs/research/2026-11-28-i2-service-memory.md)); no fix implemented, limit unchanged.** `nvmlInit()` in NVIDIA's `nvml.dll` makes a fixed ~21–23 MiB allocation on this driver. It is not released by `nvmlShutdown`, and the DLL cannot be unloaded. The agent calls it at startup even when nothing uses NVML (local-only / unenrolled). Differential on this PC: the retired machine's code (042f5bb) idles within 1 MiB of the current code; without NVML both idle at ~57 MiB, matching the retired machine's 55.6. No leak: the installed service was flat for 40 min. Separately, E1's in-process `service_process` probe keeps CUDA libraries loaded (+21 MiB), which is why the installed service now sits at ~95 MiB. Recommended: lazy NVML (controller link only), NVML in a short-lived child for enrolled nodes, no CUDA in the service for E1, and an overhead check that records private memory and NVML/E1 state. Awaiting a decision. **Update 2026-11-29: fixes 1 and 2 implemented and tested, not deployed.** Fix 1 (`7409f30`) starts NVML lazily (unenrolled replica idle 77–80 → 53–57 MiB). Fix 2 (`9991e72`) takes the enrolled node's GPU inventory from a short-lived child process, so the service never loads NVML (enrolled replica, interactive session: 90.9–92.6 → 58.4–59.6 MiB working set). **Fix 2 validated as LocalSystem in session 0 (2026-11-29, founder-run, `tools/acceptance/i2_fix2_localsystem_check.ps1`): PASS, [record](docs/acceptance/data/machines/262cc47030b1/i2-fix2-localsystem-2.json).** No reinstall was needed: the installed UDCSAgent is local-only, so it never runs the controller link that fix 2 changes. The check instead ran the staged builds' real `AgentApp`, enrolled against a local fake controller, as one-shot SYSTEM scheduled tasks (2 runs per build, fix 1 as the positive control; UDCSAgent untouched, same pid). Results: fix 1 loads nvml.dll and fix 2 never does; the child probe finds the RTX 3060 as SYSTEM in 0.8 s; the inventory reaches the controller with no error; no child is left over. Memory (agent + in-process fake controller, not gated): fix 1 working set 90.9–92.3 MiB / private 65.7–67.0, fix 2 57.7–59.0 / 37.8–39.2. The first record, [`i2-fix2-localsystem.json`](docs/acceptance/data/machines/262cc47030b1/i2-fix2-localsystem.json) (FAIL), is kept as history. Its one failed check was a harness defect: it counted the harness's own `conhost.exe`, which Windows starts for a console program run without a console, as a leftover child. Fix 1 runs, which start no probe child, showed the same single child. That record came from the earlier, uncommitted harness version. Not covered: a process started by the service control manager (service SID, SCM wrapper), which needs an enrolled installed service. **Fix 3 implemented and tested, not deployed (2026-11-29): no CUDA in the service for E1.** E1 no longer runs the `service_process` arrangement. It records it as not run (`ok: null`, `not_run: true`) and tests CUDA only in `service_child_worker`, the arrangement UDCS uses. The question `service_process` answered (CUDA works in session 0 as LocalSystem) is already recorded in `m15-e1-recheck-cd02387.json`. `m15_service_acceptance.ps1`'s `e1_used_arrangements_ok` now requires `service_child_worker` to pass and `service_process` to be not run. Measured (unenrolled replica, repo interpreter, interactive session; before → after): E1 used to add +22–23 MiB working set and +14 MiB private for the rest of the process's life and left nvcuda.dll loaded; it now adds about 1–2 MiB, within noise. Not yet measured in the installed service. **Fix 4 implemented and tested (2026-11-29): the overhead check.** `tools/acceptance/overhead.ps1` measures a process over a window of samples: working set and private bytes as min / median / p95 / max, mean CPU as percent of one core, listening TCP/UDP endpoints. It records the configuration (enrolled or local-only, nvml.dll / nvcuda.dll loaded, last E1 result, uptime, installed build markers) and evaluates B6: the maximum working set must be ≤ 80 MiB (stricter than the old single sample), CPU ≤ 0.5% of one core, 0 listening endpoints, and the configuration must be known. `m15_service_acceptance.ps1`'s `service_overhead` uses it (120 s window by default, `-OverheadSeconds`). The new `tools/acceptance/service_overhead_check.ps1` is a read-only, elevated measurement of the running service (300 s by default) that writes `service-overhead[-n].json` and never overwrites. Corrected on the way: the old CPU gate compared percent of one core against 0.5 × logical processors (8% on this PC) instead of B6's 0.5%; the recorded values (0.21% and 0.47%) pass either gate, so no past verdict changes. Also new: B6's "0 listening ports" is now checked (the running service has none). **Baseline of the installed service (2026-11-29, founder-run, [record](docs/acceptance/data/machines/262cc47030b1/service-overhead.json)): FAIL, as expected for a build with none of fixes 1–3.** c5dd16f plus the cd02387 `gpu_probe.py`, local-only, same process for about 17 h: working set 94.3–97.2 MiB (max over 80), private 69.0–72.5 MiB, CPU 0.271% of one core, no listening endpoints, nvml.dll and nvcuda.dll both loaded, and E1's `service_process` arrangement run in-process. The record has a sampler defect, since fixed: 203 samples in 300 s at a 2 s interval. `[math]::Min([int]2, 0.36)` resolves to the Int32 overload and returns 0, so the last half second of the window became a busy loop (about 52 extra samples). Its min, max and CPU are valid; its median and p95 lean toward the window's final instant. The verdict holds either way (median 95.7 MiB). Fixed in `overhead.ps1` with tests: the sleep is computed in `[double]` seconds; records now include the gaps between samples; CPU time and exit state are read through getter methods, because PowerShell turned an access-denied property read into `$null`, which recorded 0% CPU for another account's process when unelevated. Re-check, unelevated, against the same service: 150 samples in 300 s, gaps 1.87 / 2.01 / 2.04 s, working set 94.4–97.1 MiB, CPU reported as unreadable instead of 0. **Installed service upgraded to fixes 1–3 and measured (2026-11-29, founder-run, `tools/acceptance/i2_reinstall_fixes.ps1`): PASS, [record](docs/acceptance/data/machines/262cc47030b1/i2-reinstall-fixes.json).** The script backed up the old install to `C:\Program Files\UDCS\Agent.backup-c5dd16f` (`-Rollback` reinstalls it), stopped the session helper, ran `install-agent.ps1`, and verified the installed code digest (62 files, `582f378f…`, matching git for `ec44633`; agent code `8a531d7`), LocalSystem, session 0 and a new pid. The node stays local-only. Idle ([record](docs/acceptance/data/machines/262cc47030b1/service-overhead-2.json), 120 s after start, 300 s window): working set 52.7–55.1 MiB, private 39.6–41.4 MiB, CPU 0.375% of one core, no listening endpoints, neither nvml.dll nor nvcuda.dll loaded. After one E1 run ([record](docs/acceptance/data/machines/262cc47030b1/service-overhead-3.json)): 53.4–55.7 MiB, private 39.7–41.7 MiB, CPU 0.339%, nvcuda.dll still not loaded. E1 took 4 s: `service_child_worker` ran CUDA on the RTX 3060 as `NT AUTHORITY\SYSTEM`, `service_process` was recorded as not run, the SYSTEM session worker passed and the user-session worker failed as on every run. Both windows had 151 samples with median gaps of 2.01 s; the one short gap (0.25 s and 0.17 s) is the window's final partial interval. Weak points: both windows fall in the process's first 12 minutes, whereas the baseline came after about 17 h. CPU is higher than the old build's 0.271% and the 0.5% budget leaves about 25% margin; the cause has not been investigated. The PC rebooted later the same day, and the service and the helper came back on their own (observed, not a test). The installed build is now `ec44633`; the M1.5 acceptance record still describes `c5dd16f` and stays as history. A third check after the reboot ([record](docs/acceptance/data/machines/262cc47030b1/service-overhead-4.json), founder-run; its operator note says "long uptime" but the service had run 2531 s, about 42 min): PASS, working set 40.8–43.7 MiB, private 34.2–37.2 MiB, CPU 0.453% of one core, so about 10% CPU headroom. Over three samples CPU went 0.375 → 0.339 → 0.453%, higher than the old build; whether it is rising or just noise is not known. The long-uptime measurement and the CPU investigation are deferred by founder decision (2026-11-29) in favour of demo readiness. Still open: a long-uptime measurement of the installed service, the CPU headroom, and an enrolled installed service (needs a controller), which also covers the service-control-manager path fix 2 has not yet run under. I-2 stays open; the 80 MiB limit is unchanged.
- **I-3, disk interference:** the benchmark is inconclusive (see the M1.5 report).
- **I-4, leftover AppContainer profiles:** 26 `udcs.*` profiles registered to the interactive user, from test and experiment runs, logged by Windows at sign-out. Test and experiment cleanup.
- **I-5, uninstall hardening:** `uninstall-agent.ps1` uses PS 5.1 `Remove-Item -Recurse` (which can follow junctions; use the `rd /s /q` pattern). Its first run on 2026-11-28 failed with access denied on `libcrypto-3.dll` and succeeded when re-run, probably because a process still held the file. The likely holder is the session helper, which runs from the install folder: the 2026-11-29 I-2 reinstall stopped it first and replaced the files without error (consistent with this, not proof). It also leaves the service's AppContainer profiles behind.
- **I-6, representativeness:** lab image (ADR 0001 gate 2) and a second machine (ADR 0004 open item 1). They need hardware other than this PC.
- **I-7, faster GPU re-probe after an NVML failure (follow-up to I-2 fix 2, 2026-11-29):** a valid NVML failure from a healthy probe child (driver not loaded, NVML stopped responding) reports zero GPUs and withdraws GPU eligibility, failing closed by design. Recovery waits for the next 600 s inventory refresh, so one driver hiccup can make a GPU node ineligible for up to 10 minutes. Proposed: re-probe sooner (about 60 s) only while a node that last had GPUs reports an NVML error, keeping the 600 s interval otherwise (no per-minute probing on machines without an NVIDIA driver). Tests needed: recovery (the GPU comes back on the fast re-probe), persistent driver failure (the fast re-probe is bounded or backs off, and zero stays reported), and confirmed GPU removal (zero is accepted and the interval returns to 600 s). Not started; separate from fix 2.

**Outstanding acceptance requirements (none can be claimed yet):**
- M1.5 pass 1 and pass 2 on the designated acceptance machine (D-6): **not run**. The original machine's pass 2 is no longer possible; the machine is retired.
- Exposure audit from the installed service on the designated machine, then on each real lab image: **not run**. No lab image has been validated.
- A reviewed decision on each lab image's reachable items (pipes, objects, services): **not done**.
- Packages executed by the installed service: **not done**. It runs older code; upgrading it is a separate, explicit step.

**Unverified assumptions:**
- Under SYSTEM, the per-user-service and desktop violations disappear. This is expected from token membership and the private window station, but not measured.
- The audit's roots and depths are enough to find an image's exposures. They are bounded: Users depth 4, ProgramData 3, others 1–2. A deeper exposure can be missed, so review the coverage numbers.
- The OS release and build are a sufficient image key; software and patch changes need a manual re-audit.

### M2a engineering review

**Achieved and verified:**
- A job submitted over HTTPS is scheduled by pull, run under local protection in a Job Object on a real agent, reported back with progress, CPU, memory and lifecycle logs, and returned as a result the controller verifies.
- Recovery is verified for four cases: agent restart (resume, same attempt); a lost node (lease → requeue → another node); a lost assignment; and controller restart (grace).

**Weak or unverified:**
- the agent under the real service;
- separate machines;
- the result checksum is not attestation;
- logs are lifecycle-only;
- the start-up delay before a node takes work;
- 2 intermittently failing tests.

**Tech debt:**
- `jobs/service.py` holds both lifecycle and scheduling (about 400 lines). Split it when the scheduler grows (quotas, preemption).
- Lazy reaping should become a periodic task if a UI needs fresh states without polling.

**Next, in priority order:**
1. The elevated service acceptance, now including the pipeline.
2. ~~A concurrency test of the claim~~: done (PostgreSQL race tests in CI).
3. ~~Checkpoint migration~~: done (central, verified, fenced).
4. ~~The D-3 isolation decision~~: decided (ADR 0001); user code still gated.

## Acceptance gates still open for M1.5

Do not report an item as passed until it is.

1. **Elevated Windows service acceptance: pass 1 PASSED** (2026-11-22, `data/m15-service-acceptance.json`).
   - Service start, LocalSystem in session 0, no visible windows.
   - Helper and presence, workload management, graceful stop in 0.27 s.
2. **Reboot and crash recovery.**
   - Crash recovery **passed**: the service restarted in 6.1 s, and the workload resumed from its checkpoint 1.1 s later.
   - **Service start after a reboot is still open**: run `m15_service_acceptance.ps1 -AfterReboot` after a reboot.
3. **Session-0 CUDA (E1 as SYSTEM): PASSED** for the arrangements UDCS uses.
   - CUDA works in the service process (context 110 ms, 20 ms kernels), in its child worker, and inside the AppContainer (`cuInit`).
   - A worker as the logged-in *user* failed ("probe produced no result"). It is not investigated, because UDCS never runs work as the student.
   - Only on the GT 730 (CC 3.5); RTX-class hardware is still untested.
4. **Real service resource overhead: PASSED.** 55.6 MiB RSS and 44.2 MiB private (target ≤ 80 MiB), 0.68% of one core; workload jobs are excluded.
5. **PostgreSQL integration through CI: passed in CI on the feature branch** (run 44985979000, 57/57). This gate is closed for the controller only. Remaining limits:
   - The model diff ignores CHECK constraints and server defaults. The `admin_state` CHECK is covered behaviourally by `test_migration_data.py`.
   - The end-to-end TLS tests run on SQLite.
   - `main` (77ac1be) does not contain these CI and test changes until the feature branch is brought into it.
6. **Disk interference benchmark validation.** The result is inconclusive on this machine because of baseline noise (p95 noise floor +139%).

## Measured results (one machine, not a fleet guarantee)

- **B1, foreground slowdown (managed median):**

  | Class | Median slowdown |
  |---|---|
  | CPU, 1 thread | +1.3% |
  | CPU, all cores | +0.1% |
  | Memory | +0.7% |
  | GPU | 0.0% |
  | Disk | inconclusive |

  The p95 values sit near the noise floor.
- **B2, response time (all within 2 s):**

  | Trigger | Mean | Worst |
  |---|---|---|
  | Student arrives | 0.06–0.45 s | 0.52 s |
  | Pressure while locked | 1.07–1.20 s | 1.33 s |

- **Governor overhead:** about 2 ms of CPU per tick, 0.21% of one core.

## Test results

Pre-commit run, 2026-11-22, after the gate 3 review fixes (Windows 11, Python 3.12, SQLite):

| Check | Result |
|---|---|
| `uv run pytest` | **289 passed**, 15 skipped (PostgreSQL-only race tests), third-party deprecation warnings only |
| `ruff check .` | clean |
| `ruff format --check .` | clean (144 files) |
| GitHub Actions `test-windows` (run 44985979000) | 157 passed, 1 skipped (no NVIDIA driver on the runner) |
| GitHub Actions `test-postgres` (run 44985979000) | 57 passed on PostgreSQL 16 |

Not covered by this run:
- PostgreSQL, which runs only in CI;
- anything that needs admin rights;
- the service host as a real service.

## Known limitations

1. Graceful shutdown is tested in-process (< 5 s). The < 2 s target has not been measured in the service.
2. The rate limiter is per-process and in memory. Client IP is the TCP peer (no trusted-proxy handling).
3. There is no password reset, MFA or SSO. University SSO should be decided before onboarding students.
4. Re-enrolling a machine creates a new node record. A node that lies in its inventory is still accepted; verification is planned for M3.
5. The session helper is a Python process (memory cost; D-2 is open).
7. **Audit events with equal timestamps have no chronological order.** The listing now breaks ties by id, so the order is deterministic but not chronological. PostgreSQL CI exposed this: SQLite had been returning tied rows in insertion order by accident. The proper fix is a strict sequence column (a schema change, and the basis for T9 hash-chaining). That is a founder decision.
6. The threat model's T10 (malicious workload escape) is **reduced, not closed**. AppContainer is not a VM: kernel or driver exploits cross it. User code stays disabled until the ADR 0001 gate passes.

## Decisions awaiting the founder

| Decision | Status / recommendation |
|---|---|
| D-5 (first written as "D-4", which was already taken): workload token identity. As SYSTEM, the sandbox reads the signed-in student's `HKCU\Software`, `Environment` and `_Classes` through Windows' own ALL APPLICATION PACKAGES and `registryRead` grants | **Open, blocks user code. Recommendation: Option B.** The restricted token (SYSTEM and Administrators deny-only) passed in a real temporary LocalSystem service with `sidtype unrestricted`, using its own service SID for grants (details below). It uses documented APIs only, needs no account and no lab-policy dependency, and the only measured dependency is that the service token contains `BUILTIN\Users` and Everyone. The narrowest working child token (measured) keeps only `Users`, Everyone and the service SID enabled. Design recorded in [ADR 0004](docs/decisions/0004-workload-token-identity.md) (proposed, not implemented). Still to do: a re-measurement on build 22000 (it decides between B and A), the owner-rights test, then the implementation. Option A remains the fallback. |
| D-2: native session helper | open |
| D-3: execution isolation | **decided**: native AppContainer now; MXC for 24H2+ nodes later (ADR 0001) |
| Enabling user code | **not yet**: per-node admin eligibility is now built (ADR 0003); still needs ADR 0001 gate 2 (lab-image review), M1.5 pass 2 and an operator procedure for granting eligibility |
| D-4: power policy | open |
| D-6: acceptance machine after the original was retired (2026-11-28) | **Decided (founder, 2026-11-28):** this PC is the new M1.5 acceptance machine (`docs/acceptance/data/machines/262cc47030b1/`). It is new evidence, not proof of lab compatibility: the lab-image gate and the second-machine check stay open. **Done:** retired evidence preserved and pinned by hash; pass 1 and pass 2 write only the machine directory, never the retired file; machine facts (edition, build, CPU, RAM, GPU, hashed label, no host name) are recorded; a read-only `-Preflight` mode and tests cover the safeguards (`tests/test_m15_evidence_safeguards.py`, `tests/test_acceptance_evidence.py`). Review fixes: pass 2 compares GPU names, not driver versions, because a driver update across the reboot would have refused a genuine pass 2; `-EvidenceRoot` works only with `-Preflight`. `m2_isolation_service_acceptance.ps1` would have overwritten the retired `m2-isolation-service.json` once a service ran here. It now writes `machines/<label>/` and refuses to overwrite without `-ReplaceEvidence`. `m3_exposure_audit.ps1` evidence also goes to `machines/<label>/`. **Pass 1 (2026-11-28, founder-approved install, agent from e71d7bd): all 9 checks PASS** (first written as 8, a miscount). E1 works on the RTX 3060 as SYSTEM in session 0; the user-session worker fails, as on the retired machine, and is excluded by design. Service RSS was 79.5 of 80 MiB, a 0.5 MiB margin: a weak point to investigate. The E1 probe had leaked the host name (`HOSTNAME$`); it was redacted before the first commit, the probe was fixed (SID-derived identity), and a test guards against it. **Pass 2, attempt 1 (20:33): `starts_after_reboot` FAIL, a harness defect.** The delayed-auto-start service started on its own 136.8 s after boot, but pass 2 read its state before that. Kept as a FAIL in the record. The harness now waits up to 300 s, never reads PID 0, and keeps earlier attempts. **Real defect at the same reboot:** the agent did not stop cleanly at shutdown (SCM 7024, service-specific error 0x20000001, no 'stopped' log entry). `agent.log` shows a clean agent stop in 16 ms in the same second, so the failure comes after `run()` returns. Suspected (consistent, not confirmed): the Application-log write in `SvcDoRun` raised while the Event Log service was stopping, and pywin32 reports an exception escaping `SvcRun` as a non-zero stop. Fixed in code: best-effort event-log writes, failures logged to `agent.log` (`test_service_windows.py`). Not yet verified at a real shutdown: that needs the installed agent upgraded and a reboot. Pass 2 now also checks `clean_shutdown_before_boot` (SCM 7023/7024/7031/7034 since pass 1). **Reinstall and pass 1 run 2 (c5dd16f, founder-approved):** 9 recorded passes, but the E1 child workers failed. That was a regression caused by the redaction fix: pywin32 cannot load in `python -I` children. It is now fixed with a ctypes-only identity and a test that launches the probe like an E1 child, and pass 1 gains `e1_used_arrangements_ok`. **Pass 2 for run 2 (2026-11-28 21:59): all 3 checks PASS**: started on its own 132.2 s after boot, 0 SCM failures at shutdown, helper at logon. **Shutdown fix verified, cause confirmed:** at OS shutdown `ReportEvent` raised `pywintypes.error 1717` ('The interface is unknown'); it is now logged and the stop stays clean. Still open for M1.5 on this machine: an E1 run on a build with the probe fix (cd02387 is not installed), and the near-limit service RSS. **M1.5 is not accepted:** pass 2 needs a valid attempt, and the shutdown defect needs a diagnosis and fix. UDCSAgent is installed on this PC. |
| Repository license | none chosen |
| Differentiator versus HTCondor | needs to be written before M3 |

**D-5 Option B experiment (`tools/experiments/restricted_token_experiment.*`, 2026-11-28, dev PC; diagnostic only):**
- **Method:**
  - It drives the production launch path (`AppContainerIsolation`, `run_audit`, `run_selftest`) and swaps only three things: the `CreateRestrictedToken` `SidsToDisable` list, the grant SID, and the default DACL.
  - Documented APIs only: `OpenProcessToken`, `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)`, `SetTokenInformation(TokenOwner, TokenDefaultDacl)`, `UpdateProcThreadAttribute(SECURITY_CAPABILITIES, ALL_APPLICATION_PACKAGES_POLICY)`, `CreateProcessAsUserW`, job objects, and `GetTokenInformation` on the child.
- **LocalSystem run (scheduled task, session 0, run by the founder):**

  | Variant | Student-hive registry findings | Probe / self-test / kill tree / CUDA |
  |---|---|---|
  | V0 production (control) | 1,015, all six explicit student targets readable (including `RecentDocs`, `Environment` values, `_Classes`) | all pass |
  | V1 (SYSTEM and Administrators deny-only, default DACL names the grant SID) | **0**, and 0 exposure violations | all pass |
  | V2 (every group deny-only) | — | child dies `0xC0000022`: `System32`/`ntdll` grant only TrustedInstaller, SYSTEM, Administrators and Users |

  - Profile folders, credentials and `System32\config` were denied in every variant.
  - Child token in V1: low integrity, only `SeChangeNotifyPrivilege`, 2 capabilities, user SID and Administrators deny-only.
- **The same in the user context** (logon SID as the grant SID): V1 has 0 student findings and the self-test passes.
  - **Correction (2026-11-28):** I reported these rehearsals by their student findings only. Every user-context run of V1, V4 and V5 also had **1 violation**: `interactive session reachable: window WinSta0\Default (open)`.
  - **Cause:** the stand-in grant SID is the logon SID, and the interactive desktop's DACL grants it. This is one more concrete reason the logon SID is not production-valid.
  - The service runs, where the grant SID is the service SID, had **0** violations.
- **My prediction was wrong:** I expected a SYSTEM token to lack `BUILTIN\Users`. The task-created SYSTEM token has it, plus `SERVICE`, `CONSOLE LOGON`, a logon SID and `NT SERVICE\Schedule`.
- **Limits:**
  1. **Not the service token.** The experiment ran from a scheduled task, not the UDCSAgent service. The service token's groups (`Users`? the `NT SERVICE\UDCSAgent` SID from `sc sidtype unrestricted`?) are unmeasured, and B needs both.
  2. **Grant SID not valid for production.** The experiment's grant SID was `NT SERVICE\Schedule`, Task Scheduler's own SID. A task SID (`ProcessTokenSidType`) was refused for SYSTEM tasks (0x80041316).
  3. **Snapshot changed.** The snapshot manifest changed during the SYSTEM run (audit runs left it unchanged). Cause not yet found.
  4. **Broad groups still pass the normal half.** V1's child keeps `Users`, Authenticated Users and Everyone enabled, so for files those groups can read, only the AppContainer half (LPAC plus capabilities) stops it. That is the same exposure a dedicated account (option A) would have.
- **Temporary LocalSystem service run (`-AsService`, 2026-11-28, founder-run):**
  - **Setup:** hosted like UDCSAgent: `python.exe -I`, pywin32 `ServiceFramework`, `sc sidtype unrestricted`. The service deleted itself afterwards (verified: no service and no folder left).
  - **Service token groups:** Everyone, `BUILTIN\Users`, `SERVICE`, `CONSOLE LOGON`, Authenticated Users, This Organization, `NT SERVICE\UDCSTokenExperiment` (owner), a logon SID, `LOCAL`, Administrators.
  - **V0 (control):** 1,015 student-hive findings, all six explicit targets readable.
  - **V1, grant SID = the service's own `NT SERVICE\` SID:** **0 student findings, 0 violations**; self-test, kill tree and CUDA pass; no leftover profiles. Child token: SYSTEM and Administrators deny-only, low integrity, only `SeChangeNotifyPrivilege`, AppContainer with 2 capabilities.
  - **V2:** `0xC0000022`, which confirms that B depends on `BUILTIN\Users` being in the service token.
  - **Snapshot change explained:** the isolation self-test's two *host-side* (unsandboxed, SYSTEM) Python processes (`diagnostics/isolation.py:216`, `:268`) run without `-B` and write stdlib `.pyc` into the interpreter folder. It is not the sandbox. **Fixed (implemented and tested; verified as SYSTEM in the V5 service run of 2026-11-28 18:27, which reported "Snapshot unchanged (per-file)" over 1,693 files):** `-B` is now on every interpreter the agent starts:
    - host-side: the unsandboxed probe and helper in `diagnostics/isolation.py`, the GPU probe in `diagnostics/gpu_matrix.py`, and the synthetic workload in `workloads/manager.py`;
    - in the sandbox, for consistency: the module launch in `workloads/isolation.py` and the probe's child process.

    The first attempt broke 9 e2e tests: `workloads/manager.py` passed the synthetic workload's arguments to the AppContainer launch as the positional slice `argv[4:]`, so inserting `-B` shifted the bootstrap code into the workload's arguments. That fragile slice was replaced by an explicit `workload_args` list.

    `node_agent/tests/test_interpreter_flags.py` scans every `[python, "-I", ...]` argv and fails without `-B`. **Not covered:** the service host itself still starts as `python.exe -I run_service.py`, without `-B`, so the agent process still writes `.pyc` into its own install folder (SYSTEM- and Administrators-only, so this is an integrity drift, not an escalation path). Changing that is an installer/binPath change and is left for a deliberate decision, because the installed service must not be modified.
  - **Open:**
    1. **One machine:** measured only on build 26300. The build 22000 machine was retired on 2026-11-28, so a second machine, ideally a lab image, is needed.
    2. **Owner rights untested:** the child's token owner is SYSTEM, which is deny-only. Whether its files carry owner rights is untested.
    3. **Constraint:** the child keeps the service SID and the logon SID enabled. Production B must therefore never grant the service SID on agent-private data, because only the AppContainer check would then protect it.
    4. ~~Narrower variant untested~~: measured in the narrow-variant service run below.
- **Narrow-variant service run (`-AsService -Variants V0,V3–V6`, 2026-11-28, founder-run; grant SID = `NT SERVICE\UDCSTokenExperiment`):**

  | Variant | Groups left enabled (besides the grant SID) | Probe | Student findings / violations | Self-test, kill tree, CUDA |
  |---|---|---|---|---|
  | V0 production (control) | all | ran | 1,015 / 1,015 | pass |
  | V3 | `Users` | child dies `0xC0000022` | — | fail (nothing starts) |
  | V4 | `Users`, Everyone, Authenticated Users | ran | 0 / 0 | pass (21/21 checks, CUDA devices=1) |
  | **V5** | **`Users`, Everyone** | ran | **0 / 0** | **pass (21/21 checks, CUDA devices=1)** |
  | V6 | `Users`, Authenticated Users | child dies `0xC0000022` | — | fail (nothing starts) |

  - **Narrowest working token (measured):** `Users` + Everyone + the service SID enabled. SYSTEM, Administrators, `SERVICE`, `CONSOLE LOGON`, Authenticated Users, This Organization, `LOCAL` and the logon SID are all deny-only. That removes the earlier shared-logon-SID concern (open item 3, for the logon SID only).
  - **Everyone is required:** without it, process startup is denied. Which object needs Everyone is **not identified**. The user-context rehearsal gave the same pattern.
  - In V3/V6 the process is created (its token was captured), then dies during loader start-up. The failure is closed, not a partial sandbox.
  - In V5 the probe reached 5,674 registry keys, against 6,705 in V0. None of them is in a student hive.
  - Cleanup: the service was removed and no folder was left (founder verified both). The snapshot changes (43 `.pyc` files) are the known host-side self-test cause above.
- **V5 re-run after the `-B` fix (`-AsService -Variants V5`, fresh staging, 2026-11-28 18:27, founder-run):**
  - **Snapshot unchanged** (per-file, 1,693 files).
  - 0 student findings and 0 violations; no explicit student target was readable.
  - Self-test 21/21 checks, kill tree and CUDA (devices=1) pass.
  - Child token: only Everyone, `BUILTIN\Users` and the service SID enabled; the user SID is deny-only.
  - The service was removed and no folder was left (founder verified both).
  - V5 is now measured twice in a real LocalSystem service on this build.
- **Second-machine re-measurement prepared (not run; first prepared for the build 22000 machine, since retired):**
  - **Bundle:** `tools/experiments/make_d5_bundle.ps1` packages a staging of the current commit with the three scripts and `tools/experiments/RUNBOOK-other-machine.md`. The runbook covers the read-only `sc qsidtype` / `sc qc` checks, the V0/V1/V5 temporary-service run, cleanup checks and a privacy note.
  - **Window-station fix:** the experiment now uses its own window station name. The agent's `UDCSWorkloads` window station is opened, not refused, if it already exists, so on a node running UDCSAgent the experiment would have added ACEs to the installed service's live window station and desktop.
  - **Verified from an extracted copy outside the repository (user context):** V0 and V5 ran; V5 had 0 student findings and passed the self-test (21/21), the kill tree and CUDA, with the known `WinSta0\Default` user-context violation.
  - **Production note (not fixed):** `workload_desktop` would likewise adopt a pre-existing `UDCSWorkloads` window station. **Unverified assumption:** only privileged identities can create a window station in session 0 before the agent does. Other service accounts in session 0 may also be able to, and that is not measured. Until it is, treat this as a hardening item (`CWF_CREATE_ONLY`, and refuse if the name is taken) for the implementation of ADR 0004.
- **Changes B would need in production:**
  - add the SYSTEM SID to `SidsToDisable`;
  - grants name the agent's service SID instead of SYSTEM;
  - the default DACL also names the service SID (without it, the child fails with `0xC0000142`);
  - the window station and desktop grant the service SID.

## History

- **2026-11-21, M1 met.**
  - Live TLS run: enroll, then heartbeats every 5 s, then online; offline after 3 intervals.
  - A reused enrollment token was rejected, and an `http://` URL was refused.
  - No secrets appeared in the logs.
  - Test suite: 90 passed.
- **2026-11-21, operating-model clarification.**
  - The agent becomes a background service, and the local student always takes priority.
  - Research is in [docs/research/](docs/research/2026-11-21-node-operating-model.md); the design is in [node-operating-model.md](docs/architecture/node-operating-model.md).
  - Fixed: an NVML crash on old drivers.
- **2026-11-22, M1.5 implemented.**
  - The adversarial review's 25 findings were all fixed. The two high-severity ones were the installer ACL handling and the PostgreSQL migration CHECK swap.
  - Benchmark harness fixes:
    - the response wait now covers the 120 s grace plus the 30 s relax period;
    - the first all-core result (+33.5%) was noise, as an interleaved retest showed.
- **2026-11-22, ADR 0001 gate 3 (packaging and delivery).**
  - Implemented manifest, validator, CAS, resumable chunked transfer, node staging and outputs, with no execution.
  - The adversarial review found 11 issues. The high-severity one: an output manifest could grant the job owner any blob in the store. All are fixed, with regression tests and 13 of 13 fix mutations caught.
  - Full suite on Windows: 289 passed, 15 skipped (these need PostgreSQL).
- **2026-11-23, researcher client (`udcs`).**
  - Researchers can prepare, validate, upload and register packages, and attach approved environments and datasets.
  - Package submission is refused honestly while execution is disabled.
  - Catalog jobs can be submitted, watched and verified locally.
  - The adversarial review confirmed 27 findings; all are fixed with regression tests, and 14 of 15 guard mutations are caught.
  - Two latent bugs were fixed: zero-byte blob downloads, and e2e tests writing into `var/`.
- **2026-11-27, package execution pipeline (ADR 0003).**
  - Package jobs got their own contract: exit code, output digest, failure class, run limits.
  - Scheduling now checks administrator eligibility, verified AppContainer, and Python and platform compatibility before the claim.
  - The agent stages, runs in AppContainer, collects only after an empty Job Object, uploads in chunks and reports. Stale attempts cannot publish.
  - The full researcher → controller → agent → AppContainer → fetch path passes for real on one PC. Execution stays disabled by default.
  - Moved to a new PC (build 26300): uv installed from PyPI with approval; the baseline suite passed unchanged there (382 passed, 19 skipped).
- **2026-12-23, four Medium findings from a static review.**
  - Login is now limited per address as well as per address + username (`UDCS_LOGIN_ATTEMPTS_PER_IP_PER_MINUTE`, default 100, failed attempts only), with one "rate limited" audit row per address per minute.
  - Upload chunks are hashed and fsynced in the thread pool, one writer per upload.
  - The installer no longer re-owns a junction, refuses a staging folder that other accounts can change, and limits `-InstallDir` to `Program Files\UDCS`.
  - Merged with `main` 2026-12-24: the MSI's `-InPlace` install skips the staging check, since it copies nothing.
  - PostgreSQL is covered by CI. Not verified: an elevated install on a real PC, script or MSI.
  - Four tests failing on `main` fixed: the console now sorts audit detail keys (JSONB reorders them) and limits pasted-JSON depth itself (the parser's limit differs by platform); `test_state_filter` no longer queues two jobs at one instant; the elevated firewall test allows 240 s on CI runners (product limit unchanged at 60 s).
- **2026-12-24, slow clients and the database pool.** Reproduced against a local server with SQLite: 15
  unfinished chunk uploads, or 15 unread downloads, held all 15 pooled connections and an ordinary request
  got no answer within 8 s. Fixed (threat T62); the same script then showed 0 connections held and an
  answer in 0.02 s. Not measured on PostgreSQL with a real server. Still open: no read or send timeout
  for slow clients.
  - Local full run: 2411 passed, 30 skipped, 2 end-to-end tests failed. Both passed when alternated with
    unmodified `main` (agent test 6 of 6 each, pipeline test 5 of 5 each, similar times). They wait for a
    calm PC and the governor reported paging and CPU load; that this caused the two failures is inferred.
- **2026-12-24, chunk and `complete` race (threat T63).** A security review reproduced a chunk
  PUT racing `complete` on one upload: a wrong blob was stored in 7 of 60 attempts. Fixed: both
  complete routes take the upload lock and the row lock. Regression tests failed before the fix
  and pass after it, on SQLite and on PostgreSQL 16. Blobs already in a store are not re-checked.
- **2026-12-24, two upload availability defects.** Found by reading the code, then reproduced by
  tests that failed before the fix.
  - Completing the same bytes twice at once (or completing while the node's outputs were recorded)
    returned 500 on PostgreSQL, on the blob or owner row; both are now inserted with
    on-conflict-do-nothing. SQLite lets one writer in at a time, so its rows did not collide.
  - On Windows, two identical uploads could also both rename onto the new blob, and one rename was
    refused (500 on either database; 44 of 300 rounds with two threads on the store alone). The
    loser now uses the copy that is there.
  - A session left without its data by a failed commit answered 422 "content does not match"; it
    now answers 409 and asks for a new upload.
  - The session sweep could delete the file of an upload being completed (500, on Windows also for
    the unrelated request that ran the sweep), or mark a completed upload `expired`. It now takes
    the upload's locks without waiting and skips busy sessions.
  - Not covered: several processes on SQLite (no row locks); two registrations of one manifest at
    the same moment still check before they insert (read, not reproduced).

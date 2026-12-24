# Security Threat Assessment

Scope: M1 (control plane, enrollment, telemetry), plus the threats that M2 execution introduces, so they inform design now.

## Assets

1. Lab PCs and the students using them. Their availability, integrity and privacy come first.
2. Researcher code, data and results.
3. Controller: user database, node credentials, audit trail.
4. University network reputation (UDCS must not become a pivot point or a crypto-mining farm).

## Actors

| Actor | Capability |
|---|---|
| Student / researcher | Authenticated; may submit workloads (M2) |
| Student at a lab PC | Physical / local-user access to a node |
| Malicious workload author | Arbitrary code running on nodes (M2+) |
| Network attacker on campus Wi-Fi | Sniff and spoof traffic |
| Rogue machine | Tries to join as a node |
| Compromised node | Lies in telemetry, tries to reach the controller and other nodes |

## Threats and mitigations

| # | Threat | Mitigation | Status |
|---|---|---|---|
| T1 | Credential sniffing on Wi-Fi | TLS required. Agent refuses `http://`; controller refuses plaintext non-loopback binds by default | [implemented] |
| T2 | Rogue machine enrolls | Admin-issued, single-use, expiring enrollment tokens; atomic consumption; audit log | [implemented] |
| T3 | Stolen node credential reused elsewhere | Hash-only storage on the controller; DPAPI machine-scope encryption on the node; instant revocation | [implemented] (file ACLs: M7 installer) |
| T4 | Brute-force login | Argon2id; rate limits per IP + username (all attempts) and per IP (failed attempts, all usernames), one audit row per refused address per minute; uniform error message; dummy hash verification to equalize timing for unknown users | [implemented] (per-process limiter, see limits) |
| T5 | Privilege escalation (student → admin) | Permission checks on every route via a single `require(permission)` dependency; role changes only by admins; an admin can't demote themselves (prevents lockout) | [implemented] |
| T6 | Compromised node lies (fake GPUs, bogus telemetry) | Strict Pydantic bounds and size limits; `extra="forbid"`; controller clock for liveness. **A lying node can still attract jobs it can't run.** M3 should verify claims (benchmark probe on enroll) and track reputation | partial |
| T7 | Node impersonates a user (or vice versa) | Credential type prefixes; separate auth dependencies | [implemented] |
| T8 | Secrets in source or logs | No default credentials; bootstrap admin password via prompt or env var; tokens shown once; `Authorization` never logged; DB URL hidden from repr | [implemented] |
| T9 | Audit tampering | Append-only table, no update or delete API. **Not** tamper-proof against a DB admin; hash-chaining is [future] | partial |
| T10 | **Malicious workload escapes onto a lab PC** (reads the logged-in student's files, keylogging, lateral movement) | ADR 0001: each workload runs in its own AppContainer, from a privilege-free restricted token with no network capability, inside a Job Object with UI restrictions. Only its own workdir and approved inputs are granted. The self-test verifies the denials (profiles, credentials, other workloads, processes, network, registry). **Not a VM:** kernel or driver exploits cross it, and anything granted to ALL APPLICATION PACKAGES is readable. User code stays disabled until the ADR gate passes | **reduced**; tested as the interactive user, as an elevated admin (CI) and from the installed service as SYSTEM |
| T11 | Workload exhausts the PC and harms the student | Local protection (M4): Job Object limits, thresholds, preemption | open |
| T12 | Workload abuses the network (scanning, mining pools) | M2+: per-job network policy (Windows Firewall rules per job account, or a container network) | open |
| T13 | Unauthenticated admin surface exposed | All `/admin/*` require an authenticated admin; no anonymous endpoints except login, enroll, health, docs | [implemented] |
| T14 | Enrollment token leaks via shell history or process list | Agent reads the token from env var or a hidden prompt, never from argv | [implemented] |
| T15 | Controller is a single point of failure | Agents tolerate outages with back-off; running jobs (M2) must continue without the controller. HA controller is [future] | partial |

## Known M1 limitations (accepted for now)

- The rate limiter is in-memory, per process. With multiple controller workers or replicas, limits multiply. Move to PostgreSQL or Redis if scaled out.
- Client IP is the TCP peer unless the peer is listed in `UDCS_TRUSTED_PROXIES` (W1, empty by default); then it is the rightmost untrusted `X-Forwarded-For` entry, falling back to the peer on any malformed entry. A trusted proxy must overwrite or append to `X-Forwarded-For`, never pass a client's value through unchanged as its own hop. See `docs/guides/web-deployment.md`.
- The per-address login limit (T4) counts failed sign-ins. Behind NAT, or behind a proxy that is not in `UDCS_TRUSTED_PROXIES`, everyone shares one budget, so one client can block everyone's login for a minute. List the proxy in `UDCS_TRUSTED_PROXIES`; for NAT raise `UDCS_LOGIN_ATTEMPTS_PER_IP_PER_MINUTE`.
- A client with many addresses (IPv6 privacy addresses) gets a fresh per-address budget for each. Grouping by /64 was not done: a whole campus subnet often shares one.
- Sessions are not bound to a client and have no idle timeout (only an absolute TTL).
- No password reset flow, MFA or SSO. University SSO (SAML/OIDC) is likely the right long-term answer and should replace local passwords for students.

## Slow and numerous clients

Settings and per-route body limits: `docs/api/README.md`. Measured on one Windows PC, loopback and SQLite, with `tools/experiments/request_memory.py`; not load-tested on a LAN or PostgreSQL. All limits are per process. T62 covers the database pool.

| # | Threat | Mitigation | Status |
|---|---|---|---|
| T64 | **Stalled request bodies use up memory.** FastAPI reads a body before any authentication, so anyone could make the controller hold 16 MiB per connection, on every route, for as long as they liked (32 connections: +537 MiB, still held after 45 s) | Per-route size limits (8 KiB for sign-in, 256 KiB by default, more only where the data needs it, and above 256 KiB only after the session or node credential has been checked, so a caller without one has at most 256 KiB accepted, plus the socket read that crosses that line, and none of it parsed); 408 for a silence over 30 s or an average under 16 KiB/s; all bodies together share 256 MiB beyond their first 64 KiB, then 503 with `Retry-After` | [implemented, tested] |
| T65 | **Idle, trickling or abandoned connections lock everyone out,** heartbeats included. uvicorn has no header timeout, its connection limit counts silent connections, asyncio allows 60 s for a TLS handshake (1,500 unfinished ones: 629 MiB), and a client that hung up before the answer was counted until a restart | 10 s for headers and for the handshake; at most 1000 connections and 64 per address (this host and trusted proxies exempt); a closing connection is read on and aborted after 30 s | [implemented, tested]; relies on uvicorn internals, so the tests must run after an upgrade |
| T66 | **What T64 and T65 do not stop** | Since 2026-12-25 a caller without a credential can no longer fill the body budget through the large-limit routes, or have a large body parsed: it is answered 401 before the body is read (32 held 16 MiB bodies: +273 MiB and a signed-in chunk got 503, now +6 MiB and 200; one 16 MiB body of empty arrays: +475 MiB peak and `/healthz` delayed 0.64 s, now +7 MiB). Not done, accepted for now: (1) any live session or node credential still can, on routes of its own kind, permissions being checked only after the body (a student's session passes the check on the administrators' exposure-audit route); (2) the budget counts bytes received, and JSON parsing can use far more (the same body from a signed-in user: +476 MiB peak, event loop busy), so one account can stall the controller; (3) bodies up to 256 KiB are still read and parsed before authentication on ordinary routes, and charged beyond 64 KiB: at most 188 MiB at 1000 connections, which needs 16 source addresses and leaves less of the budget for uploads; (4) there is no send timeout: a slow reader keeps its connection; (5) TLS handshakes in progress are counted by neither limit, only cut off after 10 s, at about 370 KiB each; (6) 16 or more source addresses can fill the connection limit. (5) and (6) need a limit in front of the controller (firewall or reverse proxy) | open |

## Milestone 1.5 additions (background service, local protection, fleet enrollment)

| # | Threat | Mitigation | Status |
|---|---|---|---|
| T16 | **Student pre-creates or plants junctions in `C:\ProgramData\UDCS`** (Users may create folders there), so the SYSTEM service writes through them: arbitrary file writes as SYSTEM, a stolen credential, or a swapped CA / config | The installer moves aside any folder not owned by SYSTEM, Administrators or TrustedInstaller, or containing a reparse point, then applies owner = Administrators, `/reset`, and a protected SYSTEM + Administrators ACL. The service verifies owner, DACL and the absence of reparse points at every start, and refuses to lend resources if the check fails (found by the adversarial review) | [implemented]; the installer path is verified only by the elevated acceptance script |
| T17 | Rogue server squats the helper pipe name, or impersonates its clients | No `FILE_CREATE_PIPE_INSTANCE` for interactive users (an explicit `0x100082` mask instead of generic write); `FILE_FLAG_FIRST_PIPE_INSTANCE`; a listening instance always exists; clients connect with identification-only SQOS; helpers talk only to a server in session 0; remote clients rejected | [implemented, tested as a normal user] |
| T18 | Helper reports forged by the student | Attributed to the client's real session (`GetNamedPipeClientSessionId`), so a student can't speak for another session. A forged "idle" affects only their own machine and is still bounded by measured pressure (AWAY requires low non-UDCS CPU). Missing or stale reports count as ACTIVE; a report from before an unlock is ignored | [implemented, tested] |
| T19 | Lab enrollment key leaks (it is shared by a whole deployment wave) | Expiry plus a use limit; revocable at any time; nodes it creates are **pending** unless the key is auto-approve; it never becomes a node identity, and the agent never writes it to disk | [implemented, tested] |
| T20 | Old node credential reused after rotation | Two-phase rotation: the new credential is promoted on first use and the old one stops working at that moment; revocation also kills a pending credential | [implemented, tested] |
| T21 | Controller tells the node to stop (maintenance / pending / revoked), but the PC reboots while offline | The no-work state is persisted and loaded before the governor starts; an enrolled node lends nothing until the controller confirms it is ACTIVE; an unreadable state file fails closed | [implemented, tested] |
| T22 | The GPU diagnostic (E1) runs code in the student's session | It is admin-requested only (a file in the admin-only data dir); its child processes run in a kill-on-close job at IDLE priority, are killed at the timeout, and run off the main thread. The `as_user` variant exists **only** to answer E1: running workloads as the student is never acceptable | [implemented]; not run as SYSTEM yet |
| T23 | Python service hijacked through the environment or user-writable paths | A private interpreter under Program Files (admin-only); `-I` isolated mode, so no `PYTHON*` environment variables or user site; workload children get an explicit `sys.path` in a `-c` bootstrap, not `PYTHONPATH` | [implemented]; packaging verified by the acceptance script |

## Milestone 2 (catalog execution) additions

| # | Threat | Mitigation | Status |
|---|---|---|---|
| T24 | A job submission smuggles code or commands onto lab PCs | A job is a catalog `kind` plus bounded integers; there is no field for code, command lines, paths or environment. The agent builds the argv itself from a validated `WorkloadSpec` | [implemented, tested] |
| T25 | A stale or partitioned node overwrites a reassigned job's result | Fencing: a report counts only if its `(node, attempt)` matches the current assignment; otherwise the node is told to cancel | [implemented, tested] |
| T26 | A node fakes a result | The checksum detects bugs (lost or repeated units), **not** a dishonest node, which can compute it without working. Requires result attestation and node reputation (with T6) | **open** |
| T27 | Students learn which lab PC runs whose job | `node_id` is shown only to `manage_jobs`; jobs of other users are 404, not 403 | [implemented, tested] |
| T29 | A stale, partitioned or corrupt node poisons a job's checkpoint, or another node is fed a bad one | Uploads are accepted only from the current attempt's node, after SHA-256 and catalog-consistency checks and with monotonic progress; downloads are verified the same way before use; an unusable checkpoint means starting from zero. A *dishonest* node can still forge a consistent catalog checkpoint (as with T26) | [implemented, tested]; forgery by a dishonest node is open |
| T28 | A user floods the queue | Per-user unfinished-job limit (`max_active_jobs_per_user`, 429); priority above 0 is admin-only | [implemented, tested]; no per-lab or time quota yet |

## User-code packaging additions (ADR 0002)

User code execution is **disabled**. These threats concern delivery and staging, which are implemented and tested without running anything.

| # | Threat | Mitigation | Status |
|---|---|---|---|
| T30 | Malicious archive: zip-slip, symlink or hardlink entries, duplicate entries, parser bugs | No archives: a package is a JSON manifest plus content-addressed files, so there is nothing to unpack | [implemented, tested] |
| T31 | Path traversal or Windows path tricks in a manifest (`..`, drives, UNC, `:` streams, device names, trailing dots, case-insensitive duplicates, file/directory clashes) | `path_problem` plus structural validation; nodes re-check every path and that it resolves inside the staging root | [implemented, tested] |
| T32 | Junction or symlink escape when packing, staging, collecting outputs or cleaning up | Reparse points refused at packing and staging. Outputs are opened by handle without following links, and the handle's final path must be inside `out/`. Cleanup never follows a junction | [implemented, tested] on NTFS junctions |
| T33 | Hard link in outputs exports a file from elsewhere; cleanup modifies a link target | Output handle must have exactly one link; cleanup deletes without changing attributes | [implemented, tested] |
| T34 | Oversized or bomb uploads (decompression bombs, huge bodies, endless sessions) | Bounded zlib (`max_length = raw + 1`, ratio limit); body-limit middleware before buffering; per-file, package, transfer, session and quota limits, all policy | [implemented, tested] |
| T35 | Content substitution: bytes changed in transit, in the store or in a node cache | SHA-256 per chunk, of the whole blob before it is named, before entering the node cache, and again while staging | [implemented, tested] |
| T36 | Dependency confusion or typosquatting | No package index on nodes or in workloads (no network). Only exact pins, satisfied by an admin-approved, content-addressed environment | [implemented, tested] |
| T37 | Install or build scripts run on the host (`setup.py`, build backends, `.pth` hooks) | Nothing is installed or built on nodes; environments are wheel-only, built off-fleet and approved; `.pth` is refused; Python runs with `-I -S` | [implemented, tested] for refusal; execution itself disabled |
| T38 | Hash as a capability: learning or reading another user's file by knowing its digest | Transfer is skipped only for blobs the caller owns; downloads and package references need ownership; nodes may read only their current attempt's closure | [implemented, tested] |
| T39 | A node grants the job owner someone else's blob through an output manifest | An output must have been uploaded in full by that node for that attempt; one manifest per attempt; the same error for missing and foreign blobs | [implemented, tested] (review finding F1, high) |
| T40 | A node fills the controller's storage | Per-attempt output budget at session start; uploads only for the current, active attempt; dead sessions swept | [implemented, tested]; unreferenced-blob GC not built |
| T41 | User code reaches nodes while it is meant to be off | Three independent switches: a controller flag (dispatch and node endpoints), an agent constant (offer and refusal), and a per-node administrator flag checked before the claim | [implemented, tested] |
| T42 | Registering someone's content first locks them out | Package ownership is per user (`package_owners`) | [implemented, tested] |

## Package execution additions (ADR 0003)

| # | Threat | Mitigation | Status |
|---|---|---|---|
| T43 | A malicious package reads the node credential, other jobs, the data directory or the user profile | Per-run AppContainer profile; grants only on its own staging tree; no ALL APPLICATION PACKAGES access to UDCS or profile directories | [implemented, tested] on this PC as the interactive user; lab images need ADR 0001 gate 2 |
| T44 | A package reaches the network | No network capability; loopback connect denied | [implemented, tested] |
| T45 | A package leaves a process running to tamper with outputs or the node | Main exit kills the whole Job Object; outputs collected only once it is empty; `tree_survived` fails the run | [implemented, tested] |
| T46 | A package exhausts runtime, disk or memory | Runtime limit (excluding pauses), storage budget measured by opening files, Job Object memory limit, output limits at collection | [implemented, tested] |
| T47 | Incompatible or unapproved dependencies run on a node | Controller matches Python, platform and environment approval before the claim; the node re-checks Python and platform and refuses substituted manifests | [implemented, tested] |
| T48 | A stale or cancelled attempt publishes results | Uploads, output report and result fenced to the current active attempt; the result must name this attempt's output digest | [implemented, tested] |
| T49 | A node lies about AppContainer support to receive packages | Admin per-node eligibility is required as well; node attestation is not built | **open** (mitigated by the admin flag) |
| T50 | Eligibility outlives what it was based on (revocation ignored by running jobs, reimaged node, controller flag off) | One fitness rule at scheduling, every sync and every node endpoint; running package jobs requeued and cancelled; eligibility bound to the audited image and suspended on change | [implemented, tested] |
| T51 | A sandbox launched by an interactive (non-service) agent reaches the student's session | Measured on build 26300: per-user services stoppable, student desktop openable. User code is offered only by a LocalSystem agent | [implemented, tested]; SYSTEM-context absence of these is **unmeasured** |
| T52 | A lab image exposes something to ALL APPLICATION PACKAGES (vendor pipes, services, files) | Exposure audit in the service context, re-judged by the controller, required for a grant, re-run after image changes | tool [implemented, tested]; **no lab image audited yet** |
| T53 | A forged or stale audit report enables a node | Admin-only upload; the controller re-judges; refuses wrong host, future dates, non-SYSTEM context, other images, reports older than the configured age | [implemented, tested]; the report is still produced on the node, so a compromised node could forge one (as T49) |


## Web interfaces additions (W1)

| # | Threat | Mitigation | Status |
|---|---|---|---|
| T54 | **Presence and utilization inference from the resource summary.** Every student and researcher can read `GET /resources/summary`. Its G1 `utilization` block (pool CPU, memory, GPU, "in use locally" occupancy, running jobs) could reveal that a particular person is at a particular lab PC, or a single node's load. Inference routes: a small pool, where an aggregate *is* one node; reading a sub-block (GPU, occupancy) that has fewer contributors than the whole; differencing two polls when one node joins, leaves or changes state; one dominant node (many cores or adapters); rounding that still separates 0 from 1; Sybil padding with fake nodes to reach k | No identities, labs, adapter LUIDs or per-node values anywhere in the block. Only online, ACTIVE nodes with valid `usage` telemetry count. Below `k = UDCS_SUMMARY_MIN_NODES` (default 5, minimum 2) reporting nodes, every value, including the exact count, is null and nothing is computed. The GPU block needs k **nodes** with a GPU of its own (adapters don't count toward it). Values sit on a coarse grid: percentages in 10% steps (half up, clamped to 0–100), including memory, which is a percent of the counted nodes' total RAM (each node clamped to its own RAM), and `nodes_reporting`, occupancy, its denominator and running jobs to the nearest 5, which is 0 only when the true count is 0 and otherwise at least 5. So 1–7 people in use all read "5". Per-node clamping limits how far a lying node can move an aggregate. The block is computed at most once per 15 s per process (app clock), so polls closer together than that see one value. No history is stored | [implemented, tested] (`controller/tests/test_pool_utilization.py`). **Residual:** (1) *Differencing.* With one node changing between two polls, a watcher can tell that *some* node changed when a rounded value crosses a boundary (for example occupancy 7→8 reads 5→10), and a node leaving at n = k+1 changes the means by roughly that node's share. They cannot learn which node from the summary. The existing exact `online_nodes` field already reveals joins and leaves, so the risk rests on the rounding. (2) *Zero is exact.* `in_use_locally = 0` means nobody is active at any counted PC (approved by the founder). (3) *Dominance.* The means are core-weighted or adapter-weighted, so one large node can dominate. That shows its load, not presence. (4) *Sybil.* Someone holding an auto-approve lab key (T19) can enroll k−1 fake nodes and subtract their own known values, which recovers a single real node's (rounded) values, including whether it is in use. Mitigations: lab keys are pending unless auto-approve, enrollments are audited, and administrators see every node. No technical control yet. (5) *Fail-safe default.* Agents that omit `interactive_state` count as `active`, which overstates occupancy but never hides it. (6) **Open, memory: the pre-existing fields bypass G1's suppression.** `available_memory_bytes` (and `total_memory_bytes`) predate W1 and are exact sums over every online node, visible to every student. When `online_nodes` is small (1 today) they *are* one PC's exact free and installed memory, so a student can read that PC's exact used memory (total − available) and follow it poll by poll; with n nodes, differencing two polls in which one node changes recovers that node's change exactly. G1's suppression and 10% grid therefore do not protect memory until these fields change. Proposed fix (founder decision pending; the fields are unchanged so existing clients keep working): below k online nodes return `null` for `available_memory_bytes`, and at or above k round it, and `total_memory_bytes`, to a coarse grid (for example whole GiB, or report free memory only as G1's `memory.total_percent`); deprecate `available_memory_bytes` in favour of the G1 block. `online_nodes`, `total_logical_cores` and the GPU totals are exact too and reveal joins and leaves, but not load |

## Server MSI additions

| ID | Threat | Mitigation | Status |
|---|---|---|---|
| T55 | **Setup-code brute force or remote setup.** Someone creates the first administrator of a fresh install before IT does | 128-bit one-time code in an Administrators-only file; only its SHA-256 is stored, compared in constant time. `POST /setup/first-admin` and `GET /setup/status` answer only a loopback **TCP peer** (not `X-Forwarded-For`, which the BFF sets) and only while the hash file exists **and** no user exists; otherwise a 404 identical to an unknown route. Attempts share the login limiter. The console's `/setup` adds its own loopback-peer check, CSRF, and is off unless `setup_route_enabled` (only the MSI sets it). Both code files are deleted on success, and setup can't reopen without the hash file | [implemented, tested] (`controller/tests/test_setup_first_admin.py`, `console/tests/test_setup_page.py`, `web_common/tests/test_setup_host.py`). **Residual:** any local process on the server can call the setup endpoints while setup is pending; it still needs the code |
| T56 | **Private CA in the machine Root store.** An installer-generated CA trusted by the server PC could sign certificates for other sites | The CA key exists only in memory and is dropped after signing the one server certificate, so nothing else can be signed. Imported only when the installer generated it, recorded by thumbprint, removed by that thumbprint at uninstall and on `renew-tls` | [implemented, tested] (`server/tests/test_tls.py`, `test_configure.py`, `test_cli.py`); the Root-store import itself is **unverified** until the install test |
| T57 | **Portal and controller reachable on Public networks.** 443 and 8443 are opened on all firewall profiles | **Risk accepted by the founder (2026-12-04)** for the fewest install steps. TLS, sign-in rate limits, admin roles, secret and expiring enrollment keys remain | accepted |
| T58 | **Loopback is a trusted proxy.** The controller believes `X-Forwarded-For` from 127.0.0.1/::1 (the web apps), so any local process can choose its client address for rate limits and audit | Acceptable on a dedicated server; the setup endpoints ignore the header | accepted, documented |
| T59 | **Console on the LAN.** The console listens on 8444 for every interface | Firewall rule scoped to `LocalSubnet` by default (`CONSOLE_SCOPE`); admin-only sign-in; the setup page is loopback-only | [implemented, tested] (rule arguments); scope behaviour **unverified** until the install test |
| T60 | **Database password on a command line.** `DATABASE_URL` is passed to the configure step as an argument | Hidden in the MSI log (`Hidden`, `HideTarget`), never printed or logged by configure (tested), migration errors re-raised without their text. The argument is visible to local administrators while the step runs. The guide offers setting it in `controller.env` after install instead | [implemented, tested] for the log; the process-list exposure is **accepted** |
| T61 | A student swaps files in the staged build before the installer copies them into Program Files | The installer refuses a staging folder, any item in it or any parent that an account other than SYSTEM, Administrators, TrustedInstaller, domain admins or the installer's own account can change; `-InstallDir` is limited to `Program Files\UDCS`. **Does not** verify what was built: there is no signed manifest | [implemented, tested unelevated; not run in a real install] |
| T62 | **Slow clients use up the database pool.** A signed-in user or enrolled node starts chunk uploads and never sends the body, or downloads blobs and never reads them. Each held one of the 15 pooled connections, and the controller stopped answering | The chunk routes authorize, then release the connection before reading the body; every request's session closes when its handler returns, before the response is sent. **Does not** limit or time out slow clients: each still holds a socket, and an upload up to one chunk (8 MiB by default) of memory, and nothing limits how many there are | [implemented, tested] |

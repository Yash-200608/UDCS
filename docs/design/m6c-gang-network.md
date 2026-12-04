# M6c design: per-job, peers-only network access for gang ranks

- **Status:** proposed 2026-12-01 by `architect`; **not implemented, not tested.**
- **Parent:** ADR 0005 section 3 (founder decision: per job, peers only).
- **Labels:** V = verified in Microsoft docs or in the code; A = assumption; U = unknown, to be measured by experiments E0–E12.

## Goal

A package gang rank can reach its peers' ranks over TCP, and nothing else. Every other workload keeps exactly its current sandbox.

## Defects in the current hooks (V, read from the code)

1. **Release can run while the rank is still running.** On cancel, ack and newer attempt, `_release_gang` runs right after an asynchronous `queue_request("remove")`. The rank process may still be alive at that moment. Removing its block rules then would leave a process holding a network capability with no confinement.
2. **The contract promises something impossible.** It says release removes the capability, but capabilities are fixed when the process is created (`appcontainer.py:545-553`).

## A. Capability and confinement

**Decision:** option A1. The rank gets `privateNetworkClientServer`, and package-scoped block rules cover every non-peer address in both directions. Option A0 replaces A1 if experiment E5 passes. A0 grants no capability and relies only on package-scoped allow rules, so it fails closed.

- `GANG_CAPABILITIES` is a subset of `{privateNetworkClientServer}`, stored as a reviewed constant. `internetClient` and `internetClientServer` are never granted without a new ADR decision.
- A node whose gang address is on a **Public**-category interface is not eligible.

**Rules per rank:**
- Every rule has `Package` = the rank's package SID, `Profile` = Any, `Enabled` = True and `Group` = "UDCS gang network".
- Names follow `UDCS-gang-<scope>-<job_uuid>-<gang_attempt>-<role>`, where `<scope>` is 8 hex characters from the agent's data-dir scope.
- `<allowed ports>` is `gang_port_range` plus the local dynamic TCP range, recorded at readiness.

| role | dir | action | proto | remote | other |
|---|---|---|---|---|---|
| in-block | in | block | any | complement of peers (v4+v6) | |
| out-block | out | block | any | complement of peers | |
| out-ports | out | block | TCP | peers | remote ports outside allowed ports |
| out-udp | out | block | UDP | peers | |
| out-icmp4 | out | block | ICMPv4 | peers | |
| out-icmp6 | out | block | ICMPv6 | peers | |
| in-ports | in | block | TCP | peers | LocalPort = every port outside allowed ports |
| in-udp | in | block | UDP | peers | |
| in-allow | in | allow | TCP | peers | LocalAddress = own gang addr; LocalPort = allowed ports |
| out-allow | out | allow | TCP | peers | RemotePort = allowed ports |

Block rules take precedence over allow rules (V). There are ten rules: eight blocks, created first, then two allows.

Review changes (agent side):
- A rule has one protocol, so "all but TCP/UDP" cannot be one rule: only ICMPv4 and ICMPv6 to peers are blocked outbound. Other IP protocols outbound stay unblocked (a sandboxed process has no raw sockets, A). Inbound non-TCP traffic is stopped by the profile default, so readiness requires `DefaultInboundAction == Block` on all three profiles.
- The constant script carries the role table (direction, action, protocol), derives each rule from the role, refuses a request that disagrees, and requires non-empty remote addresses for every role. A test keeps the script's table equal to `ROLE_SPECS`.
- Eligible interface categories: Private and DomainAuthenticated only (Unknown and Public are refused).
- Peer policy: without `gang_peer_networks` in `agent.toml`, peers must lie in the subnets of this node's own Private/Domain interfaces (and inside the private ranges). An explicit list must itself be private ranges. Malformed gang settings switch gang networking off; they never fall back to defaults.
- Runtime: a worker thread refreshes readiness (10 min; 1 min after a failure), re-reads registered ranks' rules from the ActiveStore and re-checks the firewall status at least every 2 minutes. A mismatch, or a node that can no longer confine, unregisters the ranks, ends them through the manager's remove path (infrastructure failure) and stops advertising; one unreadable check is tolerated, two in a row revoke. `capacity()` reads cached readiness only (stale after 20 min). `prepare()` stays synchronous with a 90 s PowerShell budget per sync, then fails closed.
- `prepare()` unregisters the workload before any firewall call, and a failed `apply` never removes the rules of a still-registered attempt.
- `has_process` is read from the job object's live process ids, and a tree that survived its kill keeps its rules.
- Re-audit fixes: (N1) the controller never places a gang rank on a node with an active rank of a different gang, and such a node does not offer. (S1) the script rejects `-` and `/` in remote addresses of allow rules (single hosts only). (S2) the script requires all ten roles, blocks before allows, in one apply. (N3) `prepare()` of an attempt that is already registered only re-reads its rules; an attempt whose grant was handed out stays protected from a failed apply's cleanup until `release()`. (N4) a derived peer policy is refused when a subnet is wider than /16 (IPv4) or /64 (IPv6): `gang_peer_networks` must then be explicit. (N5) the uninstaller pattern covers all ten roles, checked against `ROLES` by a test. (N7) each `apply`/`remove_job` in `prepare()` gets `min(60, budget left)` as its runner timeout.

## B. Mechanism

The agent drives PowerShell 5.1's NetSecurity cmdlets.

- **Command line:**
  - `argv` is constant: `<GetSystemDirectory>\WindowsPowerShell\v1.0\powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand <constant script>`.
  - The environment is restricted to `SystemRoot`, `windir`, `TEMP` and `PSModulePath` (the System32 modules folder).
  - The request travels as JSON in the environment variable `UDCS_FW_REQUEST`. No request data is ever placed in `argv` or concatenated into code, and `Invoke-Expression` is never used.
- **Process limits:** run with `CREATE_NO_WINDOW` and `shell=False`. Time out after 60 s and kill. Read stdout as one JSON object, at most 64 KiB.
- **Python validates every value:**

  | Value | Rule |
  |---|---|
  | `job_id` | canonical UUID |
  | `attempt` | int from 1 to 10^9 |
  | IP addresses | parsed with `ipaddress` |
  | package SID | `^S-1-15-2(-\d{1,10}){7}$` |
  | scope | `^[0-9a-f]{8}$` |

  The script re-checks each value against a character whitelist before passing it as a typed parameter.
- **Read-back:** after `apply`, the script reads the rules back from `-PolicyStore ActiveStore`. Python compares them with what it expected. Any mismatch raises `GangNetworkError` and removes the rules.
- **Operations:**
  - `status`: firewall profiles, `mpssvc`, `AllowLocalFirewallRules`, interface categories, dynamic port range.
  - `apply`.
  - `remove_job(keep_attempt)`.
  - `sweep`: removes this agent's own rules.
- **Isolation for testing:** the runner sits behind an interface, so tests can use a fake runner.

## C. Testing on one PC

Product code creates **no** loopback exemptions. On one PC we verify:
- rule create, read-back and remove;
- that package scoping causes no collateral effects;
- outbound confinement against a real LAN device.

Inbound traffic and real two-rank traffic are a **two-machine** acceptance item.

## D. Lifecycle

`GangNetwork` is one object per agent. It holds the firewall backend, an in-memory confined set and a pending-removal set. No ledger file is persisted.

1. **Start**, in `App.run`, before `WorkloadManager` is created. Only when `GANG_NETWORK_ENABLED` is set and the agent runs as LocalSystem:
   - sweep every rule matching `^UDCS-gang-<own scope>-...$`;
   - measure readiness. If readiness fails, gang networking is not offered.
2. **Prepare**, on the sync thread, before the add is queued, and for **package** ranks only:
   - check readiness;
   - create this attempt's rules, blocks first, and verify them;
   - only then delete this job's rules for other attempts;
   - register `(workload_id, gang_attempt, package_sid)`.
3. **Launch**, on the governor thread, under the manager lock. A spec with `gang_network=True` gets a `NetworkGrant` only if it is registered for the same attempt. Otherwise the run fails at once with outcome `network_unconfined`, with no retries.
4. **Release**, on every end path: unregister immediately and add the job to the pending-removal set.
5. **Pending removal**, on each `build_request`: delete a pending job's rules only when the job is not held and a snapshot shows no process for its workload. On failure, retry at the next sync.
6. **Shutdown:** no firewall calls. `KILL_ON_JOB_CLOSE` kills the processes. Leftover rules match no running process, and the next startup sweep or the uninstaller removes them.

## E. Contract

- `WorkloadSpec.gang_network: bool = False`. It is valid only for a package run in an AppContainer with every gang field set.
- `AppContainerIsolation.sandbox(..., network=False)` adds `GANG_CAPABILITIES` only when `network=True`.
- `launch_package(..., network_grant=None)` checks that the grant's SID equals the container's SID, and raises `NetworkUnconfined(IsolationUnavailable)` on a mismatch.
- Non-gang and catalog workloads produce an identical `SandboxSpec`.
- `NodeJobCapacity.gang_network: bool` is omitted from the wire when False.
- The controller offers package gang ranks only to nodes that send `gang_network=True`. Upgrade the controller before the agents.

## F. Exposure and B6

B6 is restated as: "0 listening endpoints **owned by the agent service process**. A gang rank's sockets belong to its workload, exist only while the rank runs, are confined by package-scoped rules to its peers, and are audited per job (`audit-exposure --gang-network`), not counted in B6."

In the audit's gang mode:
- The probe runs with the gang capability and the gang rules for the documentation peer `192.0.2.1`.
- Connections to the Internet, to non-peer LAN targets and to host listeners must all fail with a local-block error. WSA 10013 means blocked locally. 10061 (refused) means the packet reached the target, so it is a violation.

## Gating

`GANG_NETWORK_ENABLED = False` is a code constant, like `USER_CODE_ENABLED`. It may become True only after all of these:
- **E4** passes;
- **E10** is consistent;
- **E12** completes in under 30 s;
- **E2 or E5** succeeds on a Private or Domain network;
- the evidence has been reviewed.

Real use also needs a two-machine run.

### Measured on 262cc47030b1 (2026-12-01, founder-run, `m6c-network-experiments-4.json`)

Runs 1–3 are kept as history. Run 1 lost the capability experiments to a probe bug. Runs 2–3 reused one package SID across capability sets, and their baselines contradicted each other. In run 4, every capability set and every rule test used a fresh SID. Every baseline repeated identically, and every control (before and after the rule) agreed.

- **E1 (no capability):** LAN, Internet, DNS and listen are all blocked (10013 / 11003).
- **E2 (`privateNetworkClientServer`):** the LAN target (RFC 1918, reached through an interface whose category is **Public**) is reachable. The Internet is blocked. DNS resolves. Listen works.
  - Windows classified the address as private per remote address, not by the interface profile. This corrects the "probably classed as Internet" assumption above.
- **E3 (`internetClient`):** the Internet is reachable and the LAN is blocked.
- **E4p, the decisive test:** `privateNetworkClientServer` with a package-scoped outbound block of the LAN target.

  | Step | LAN target | Host |
  |---|---|---|
  | Control before | reachable | — |
  | With the rule | **blocked** | still reaches the LAN |
  | Control after | reachable | — |

  **Package-scoped rules bind to CreateProcess LPAC containers, and only to them** (V).
- **E4 (`internetClient`):** with the complement rule (everything except the LAN target) in place, the Internet is blocked. It is restored when the rule is removed, and the host is unaffected (V).
  - The single-block and bystander cases were uninformative here, because `internetClient` does not reach the LAN anyway.
  - Bystander isolation is therefore not proven. A mismatch would over-block, never leak.
- **E5:** a package-scoped allow rule with no capability opens nothing. **A0 is not viable, so A1 stands** (V).
- **E7:** with the capability, a container can listen and connect to itself on its LAN address and on loopback (rank 0's TCPStore works). Without the capability this is blocked.
- **E11:** DNS resolves with the capability and is blocked without it. No package-scoped rule can stop this. **The DNS exfiltration residual is real and needs a founder decision.**
- **E10 / E12:** a rule is visible after about 0.37 s, and status, apply, read-back and remove take about 3 s in total.

**Gate status:**
- **Met:** E4 (via E4p), E10, E12, E2.
- **Still open before `GANG_NETWORK_ENABLED` may be set:**
  1. ~~The founder's decision on the DNS residual.~~ **Accepted for now by the founder (2026-12-01):** a gang rank can resolve names through the system resolver; no package-scoped rule blocks it. To revisit before real use (campus DNS filtering for lab PCs is the mitigation).
  2. The readiness rule still refuses this PC, because its Ethernet is Public. Given E2, the founder may relax that rule to "private remote addresses" with care, or set the LAN to Private.
  3. Inbound traffic (E6) and real two-rank traffic both need a second machine.

**First elevated runs in CI (2026-12-02, GitHub Windows runner):**
- They found and fixed a StrictMode bug: a one-item list became a bare value, so every real apply failed.
- With the fix, apply, read-back from ActiveStore, removal and the own-scope sweep all pass on a real firewall.
- **Timing on the runner:**
  - applying the 10 rules took 44.9 s;
  - one status or sweep call took 30.2 s.

  On 262cc47030b1 the whole cycle took about 3 s.
- **Effect on slow lab PCs:** `prepare` fits within its 90 s budget per sync, but it can take tens of seconds. Measure it (E12) on each real lab image before enabling.

## Implementation tasks (worker)

1. **`shared/src/udcs_shared/jobs.py`:** add `NodeJobCapacity.gang_network: bool = False`, omitted from the wire when False. A capacity with the flag off must serialize byte-identically to today.
2. **`controller/src/udcs_controller/jobs/gangs.py`:** in `_eligible` and the offer path, a package rank also requires `capacity.gang_network`. Catalog gangs are unchanged.
3. **`winplat/appcontainer.py`:** add `derive_package_sid(name)`, which does not create a profile, and the constant `PRIVATE_NETWORK_CAPABILITY`.
4. **`winplat/firewall.py`** (new):
   - pure functions: `complement_ranges(peers)`, `build_rule_set(scope, job_id, attempt, package_sid, own, peers, ports)`, `verify_readback(expected, actual)`, `RULE_NAME_RE`;
   - `PowerShellFirewall(runner)` with `status`, `apply`, `remove_job(keep_attempt)` and `sweep`;
   - the constant script;
   - the default runner: absolute path, fixed `argv`, restricted environment, timeout and kill, output cap.
5. **`gang_network.py`** (rewrite):
   - `GangNetwork(isolation, backend, scope, peer_networks)` with `startup_sweep()`, `ready()` (cached, refreshed every 10 min), `prepare(job_id, gang, workload_id)`, `grant(workload_id, attempt) -> NetworkGrant | None` (thread-safe, with its own lock), `release(job_id)` and `process_pending(snapshot, held)`;
   - keep `GangNetworkError` and `GANG_NETWORK_ENABLED = False`;
   - update the docstring.
6. **`workloads/manager.py`:**
   - add `WorkloadSpec.gang_network` with validation, and `WorkloadManager(network=None)`;
   - `_start_package` requests a grant and, without one, fails terminally with `network_unconfined`;
   - add `has_process` to `job_snapshot`;
   - registry files written before M6c must still load.
7. **`workloads/isolation.py`:** add `package_sid(workload_id)`, `sandbox(network=)`, and `launch_package(network_grant=)` with the SID check. Fix the docstring at line 216.
8. **`jobs.py`:**
   - `JobSync(network=None)`;
   - prepare only package ranks, and set `gang_network=True` in the spec only after prepare succeeds;
   - `_release_gang` calls `network.release(job_id)` unconditionally (idempotent);
   - `build_request` calls `network.process_pending(snapshot, set(self._assignments))`;
   - `capacity.gang_network = user_code_offered(...) and network is not None and network.ready()`;
   - remove the note-only error branch for catalog ranks.
9. **`app.py`:** on Windows, when enabled and running as LocalSystem, build `GangNetwork` and call `startup_sweep()` before creating `WorkloadManager`. Pass it to the manager, the isolation layer and `JobSync`. Leave the `finally` block unchanged.
10. **`config.py`:** add `gang_peer_networks`, a validated list of CIDRs. The default is RFC1918 plus `fc00::/7`.
11. **`diagnostics/exposure_audit.py` and `exposure_probe.py`:**
    - add a `--gang-network` mode with `lan_targets` and error classification;
    - write a separate report that is never uploaded as the user-code eligibility audit;
    - remove the rules in a `finally` block.
12. **`infrastructure/windows/uninstall-agent.ps1`:** remove rules whose name matches `^UDCS-gang-` (strict regex).
13. **`tools/acceptance/m6c_network_experiments.ps1` and helper `tools/acceptance/m6c_sandbox_net.py`:** see the experiment section below.
14. **`pyproject.toml`:** add marker `elevated: needs an elevated Windows session; creates and removes Windows Firewall rules`. Update the B6 row in `docs/architecture/node-operating-model.md`.

## Tests (test-engineer)

### Unit tests

These run on all platforms. A fake runner records `argv` and the environment and returns scripted JSON.

1. **`complement_ranges`, property-style:** peers plus complement cover all of v4/v6 with no overlap. Cover a single peer, 16 peers, adjacent peers, boundary addresses and mixed v4/v6. IPv4-mapped v6 addresses are normalised.
2. **Peer validation rejects:**
   - loopback, unspecified, multicast, broadcast, link-local and reserved addresses;
   - addresses outside `gang_peer_networks`;
   - duplicates;
   - a peer count that differs from `world_size`;
   - `peers[rank]` not being a local address.
3. **Injection attempts never reach the runner:**
   - `job_id` values such as `"x'; Remove-NetFirewallRule -All; '"`, `$(calc)`, an embedded newline, or a non-canonical UUID;
   - peers such as `"10.0.0.1,Any"` and `"10.0.0.1; ..."`;
   - a SID that is not `S-1-15-2`.

   For every operation, `argv` must equal the constant exactly, and the request appears only in `UDCS_FW_REQUEST`. The script constant has no format placeholders, and its encoding is pinned by a hash.
4. **Runner failures:** timeout (process killed), non-zero exit, malformed JSON, output over 64 KiB, `ok:false` and a partial apply each raise `GangNetworkError` and schedule removal.
5. **Read-back mismatches fail:** wrong package, missing rule, `Profile` not Any, `Enabled` false, wrong action or direction, or a different address set.
6. **Ordering:**
   - a new attempt runs `apply(attempt 2)` before `remove_job(keep=2)`;
   - blocks are created before allows;
   - release while `has_process` is true removes nothing; the next sync with no process removes.
7. **`JobSync` paths:**
   - completed, cancel, ack, newer attempt and `_fail_package` each lead to exactly one eventual removal;
   - `GangNetworkError` fails a package rank as an infrastructure failure, with no add queued;
   - catalog ranks never call prepare;
   - non-gang jobs never touch the network object.
8. **The grant gate:**
   - `gang_network` without a grant ends with outcome `network_unconfined` after one start, `launch_package` is never called, and there are no retries;
   - a grant for another attempt is refused;
   - `release()` followed by a launch is refused.
9. **Sandboxes:**
   - a non-gang `SandboxSpec` equals its pre-M6c value;
   - a gang spec adds exactly `GANG_CAPABILITIES`;
   - a static test checks that no `internetClient*` capability is ever present.
10. **`WorkloadSpec`:** validation, and a registry round trip that includes a pre-M6c registry file.
11. **Capacity flag:** True only if enabled, ready, user code is offered and a network object exists. Omitted when False.
12. **Sweep:** removes only rules matching the own-scope regex. Decoys that must survive: another scope, `UDCS-gang-evil`, a name with a trailing suffix, and non-UDCS rules.
13. **Disabled constant:** with `GANG_NETWORK_ENABLED` False, the runner is never invoked, at start or at sync.
14. **Controller:** a node without `gang_network` gets no package ranks. Catalog gangs are unchanged.

### Elevated integration tests

Marked `elevated`; skipped unless on win32 and `IsUserAnAdmin()`.

1. Real `apply`, read-back and `remove_job` for a throwaway profile's SID. `ActiveStore` must show the rules, and nothing may remain afterwards.
2. The sweep removes only its own scope.
3. **Confinement:** an LPAC sandbox with the capability and the rules, with peers = {192.0.2.1}. Connections to 1.1.1.1:443 and to `UDCS_TEST_LAN_TARGET` (skipped if unset) are blocked locally. The host process reaches the same target, which shows there is no collateral blocking.
4. Unelevated: a clean `GangNetworkError`, and nothing created.
5. Latency is recorded, with an assertion of at most 30 s.

## Security invariants (security-auditor)

1. A process that holds a network capability is created only through `launch_package` with a `NetworkGrant`. The grant's SID must equal the container's, and its attempt must equal the spec's. A grant exists only after the full rule set has been created and verified from `ActiveStore`.
2. Non-gang workloads and catalog gang ranks get exactly the pre-M6c capabilities (runtime and `registryRead`) with LPAC.
3. Gang capabilities are a subset of `{privateNetworkClientServer}`. `internetClient` and `internetClientServer` are never granted.
4. Every UDCS rule has a validated `S-1-15-2` package SID, `Profile` Any and `Enabled` True. A rule without a package is never created.
5. Inbound traffic to a rank is TCP from the peer set only, to its own gang address and the allowed ports. Non-peer traffic is blocked both ways. Outbound to peers is TCP to the allowed ports only, and UDP to peers is blocked.
6. Request data never becomes code. This holds through a fixed `argv` with an absolute System32 path, `-NoProfile`, a constant `-EncodedCommand`, a restricted environment, data in one environment variable, `shell=False` and no `Invoke-Expression`. Every value is validated twice.
7. Peers are unicast, inside the private-network policy, unique, and `count == world_size`. The node's own entry is a local address.
8. Rules are removed only after the job is unregistered and then a snapshot shows no process. A new attempt's rules exist before the old attempt's rules are removed.
9. The agent removes only rules matching `^UDCS-gang-<own scope>-<uuid>-<n>-<role>$`. Product code creates and removes no loopback exemptions.
10. The design fails closed. A disabled firewall profile, `mpssvc` not running, `AllowLocalFirewallRules=False`, a Public gang interface, not running as LocalSystem, the constant being off, or any error leads to no `gang_network` capacity or to an infrastructure failure. There is never an unconfined fallback.
11. The service process listens on nothing (B6). Shutdown makes no firewall calls (B5). Firewall work never runs on the governor thread (B2).
12. Evidence contains no host names, user SIDs or IP addresses; machines are identified by label only.

## Experiment script: `tools/acceptance/m6c_network_experiments.ps1`

**How it runs:**
- It must be run elevated, and it never elevates itself.
- It dot-sources `evidence_paths.ps1` and writes `docs/acceptance/data/machines/<label>/m6c-network-experiments[-n].json`, choosing the next free name.
- **Naming:** everything it creates is named `UDCS-exp-m6c-<random 8 hex>-*`, and its profiles are `udcs.m6cexp.<random>`.
- **Cleanup:** a `finally` block removes everything it created, verifies the removal and records `cleanup_ok`.

**Parameters:**
- `-LanTarget ip:port` is required: a LAN device with an open TCP port.
- `-SecondLanTarget` is optional.
- Opt-in switches: `-TryPublicCategory` (restored in `finally`), `-TryLoopbackExempt` (exemptions are removed and verified) and `-UseWsl`.

**What it records:**
- Addresses are recorded only as roles (`lan_target`, `internet`, `self_lan`, `loopback`) and classes (rfc1918, public, cgnat), never as raw IPs.
- Package SIDs are recorded only as the `S-1-15-2` prefix.

The helper `m6c_sandbox_net.py`, run with the repo venv's Python and `-I`, starts an LPAC AppContainer with the chosen capabilities using `udcs_agent.winplat.appcontainer`. It returns JSON with the WSA error code for each operation.

| # | What | Settles / gates |
|---|---|---|
| E0 | **Environment:** build, edition, firewall profiles from `ActiveStore`, network categories, `mpssvc`, PowerShell version and language mode, dynamic port range | readiness inputs |
| E1 | **No capability, no rules:** listen; connect to the LAN target, 1.1.1.1:443, DNS, own LAN IP and a 127.0.0.1 host listener | baseline is fully blocked |
| E2 | **`privateNetworkClientServer`, no rules:** same probes | address classification; whether listening works under LPAC (A1) |
| E3 | **`internetClient` only:** outbound to the LAN target and 1.1.1.1 | whether the LAN is classified as Internet or private |
| E4 | **E2 plus a package-scoped outbound block of the LAN target**, then the complement form; the host connects to the same target meanwhile | rules match CreateProcess LPAC containers, with no collateral blocking (**required**) |
| E5 | **No capability, plus a package-scoped outbound allow to the LAN target** | A0 vs A1 |
| E6 | **Inbound** (`-UseWsl` or a second device) | two-machine item |
| E7 | **Within one container:** listen on own LAN IP and on 127.0.0.1, then connect from the same process | rank 0's TCPStore; gates M6d |
| E8 | **Two containers, two SIDs, one host** (optional exemption) | informational |
| E9 | **`-TryPublicCategory`:** E2–E4 repeated on a Public network | Public ineligibility |
| E10 | **`ActiveStore` read-back:** formats, delay before rules appear, wildcards | verifier design |
| E11 | **DNS from a container with the capability** | DNS exfiltration residual; a founder decision if it resolves |
| E12 | **Timing** of status, apply (8 rules), read-back and remove | timeouts |

## Residual risks

| Risk | What settles it |
|---|---|
| Package-scoped rules may not apply to CreateProcess LPAC containers (U) | E4 |
| Cross-subnet campus peers may not count as "private" (U) | A two-machine campus test; possibly the Group Policy "Private network ranges for apps" (A, unverified) |
| DNS through the system resolver (U) | E11 |
| Domain GPO with `AllowLocalFirewallRules=False` | Readiness check and read-back; needs a domain image to test |
| PowerShell latency, Constrained Language Mode or AppLocker | E0, E12 (fails closed) |
| Dynamic port ranges that differ between peers | E0 on each image |
| A new agent talking to an old controller is rejected (`extra=forbid`) | Upgrade the controller first |
| No second machine (D-6) | A founder decision |

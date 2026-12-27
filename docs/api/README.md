# Controller API (v1)

Base path `/api/v1`. JSON request and response bodies. Interactive schema at `/docs` (OpenAPI), generated from the code, which is the source of truth.

Every response carries `X-Request-ID`. Clients may send their own (≤ 64 chars, `[A-Za-z0-9._-]`), and the agent always does. Errors use FastAPI's shape: `{"detail": ...}`.

## Authentication

| Caller | Header | Credential |
|---|---|---|
| User | `Authorization: Bearer udcs_s_…` | session token from `POST /auth/login` |
| Node agent | `Authorization: Bearer udcs_n_…` | node credential from `POST /agent/enroll` |

The prefixes let each endpoint reject the wrong credential type immediately. A node credential is never accepted on user endpoints, and a session token is never accepted on agent endpoints.

## User endpoints

| Method & path | Permission | Purpose | Status |
|---|---|---|---|
| `POST /auth/login` | public, rate-limited | `{username, password}` → `{access_token, expires_at, user}` | [implemented] |
| `POST /auth/logout` | any user | revoke current session | [implemented] |
| `GET /auth/me` | any user | current user | [implemented] |
| `GET /resources/summary` | `view_resource_summary` (all roles) | aggregate capacity: online nodes, cores, RAM, GPU models & VRAM, without exposing node identities; plus `utilization`, aggregate pool activity that stays suppressed below k nodes (see [Pool utilization](#pool-utilization-g1)) | [implemented] |
| `POST /admin/users` | `manage_users` | create user | [implemented] |
| `GET /admin/users` | `manage_users` | list users | [implemented] |
| `PATCH /admin/users/{id}` | `manage_users` | change role / deactivate (can't demote or deactivate yourself) | [implemented] |
| `POST /admin/enrollment-keys` | `manage_enrollment` | `{lab, ttl_minutes, max_uses, auto_approve, note}` → lab key shown **once** (M1.5; replaces `/admin/enrollment-tokens`) | [implemented] |
| `GET /admin/enrollment-keys` | `manage_enrollment` | keys with use counts (never the secret) | [implemented] |
| `POST /admin/enrollment-keys/{id}/revoke` | `manage_enrollment` | stop further enrollments; enrolled nodes unaffected | [implemented] |
| `GET /admin/nodes` | `view_nodes` | node list with connectivity, inventory, latest telemetry | [implemented] |
| `GET /admin/nodes/{id}` | `view_nodes` | node detail | [implemented] |
| `POST /admin/nodes/{id}/approve` | `manage_nodes` | `pending` → `active` (audited) | [implemented] |
| `POST /admin/nodes/{id}/state` | `manage_nodes` | `{admin_state: active \| maintenance}`; refused for `pending` nodes (approve first) | [implemented] |
| `POST /admin/nodes/{id}/revoke` | `manage_nodes` | permanently revoke node credential | [implemented] |
| `GET /admin/audit-events` | `view_audit` | newest first, `?limit=&action=&before=`; paging: see [Paging](#paging-g3) | [implemented] |
| `GET /admin/packages` | `manage_jobs` | `?state=pending&kind=&limit=&before=` (`state` is required and only `pending` exists): environments and datasets awaiting approval, newest first, as `{items[digest, kind, name, version, owner_username, created_at, total_bytes, file_count], next_cursor}`; user packages are never listed; `before` is the previous `next_cursor` (invalid → 422) | [implemented] |
| `POST /jobs` | `submit_jobs` (all roles) | `{name?, kind: cpu\|memory\|disk\|gpu, total_units, memory_mb?, priority?}`: catalog workloads only (no user code); priority > 0 needs `manage_jobs`; 429 over the per-user unfinished-job limit | [implemented] |
| `GET /jobs` | `submit_jobs` | own jobs, newest first; `?state=&limit=&before=`; `?all=true` lists everyone's for `manage_jobs`; paging: see [Paging](#paging-g3) | [implemented] |
| `GET /jobs/{id}` | owner or `manage_jobs` | state, `local_state` (the node's governor view, e.g. paused), progress, attempt, failures, requeues, CPU seconds, memory, `last_report_at` (when the controller last applied the assigned node's sync report; `null` while queued or after a requeue; no node identity); `node_id` only for `manage_jobs`; others' jobs are 404 | [implemented] |
| `POST /jobs/{id}/cancel` | owner or `manage_jobs` | 409 if already terminal; the node stops and purges it on its next sync | [implemented] |
| `GET /jobs/{id}/logs` | owner or `manage_jobs` | lifecycle log: controller events plus the node's governor events | [implemented] |
| `GET /jobs/{id}/result` | owner or `manage_jobs` | `{result: {units, checksum}, verified}`; 409 unless succeeded | [implemented] |

## Paging (G3)

`GET /jobs` and `GET /admin/audit-events` page with a keyset cursor, so rows are neither skipped nor repeated when several share a timestamp. Response bodies stay bare lists.

- When another page exists, the response carries `X-Next-Cursor: <cursor>` and `Link: <path?...&before=<cursor>>; rel="next"`. The link keeps the other query parameters.
- Send the cursor back as `?before=<cursor>` to get the next, older page. The cursor is opaque: do not parse or build one. An invalid cursor is 422.
- No header means the last page. `GET /admin/packages` is the exception: it returns `next_cursor` in its body, and `before` takes that value.
- CLI behaviour is unchanged: without `before`, the first page is returned as before.

## Pool utilization (G1)

`GET /resources/summary` carries `utilization`. It is the same for every role, and it is aggregate only: never per node, never per lab, with no hostnames, IPs, node ids or GPU adapter ids. The fields that existed before are unchanged.

```json
"utilization": {
  "suppressed": false, "k": 5, "nodes_reporting": 40,
  "cpu": {"udcs_percent": 30, "total_percent": 50},
  "memory": {"udcs_percent": 10, "total_percent": 40},
  "gpu": {"suppressed": false, "gpus_reporting": 38, "udcs_percent": 20, "total_percent": 30},
  "occupancy": {"in_use_locally": 10, "of_nodes": 40},
  "jobs_running": 15
}
```

- **Who counts** (`nodes_reporting`): online, `active` nodes whose latest telemetry validates and includes `usage`, rounded to the nearest 5 like `occupancy.of_nodes` (the two are equal). Nodes in maintenance, pending, revoked or offline, and agents that don't send `usage`, are left out.
- **Suppression.** While `nodes_reporting < k`, `suppressed` is `true` and every value, including `nodes_reporting`, is `null`. The GPU block is also suppressed (`gpu.suppressed: true`, values `null`) while fewer than k **nodes** report at least one GPU.
- **Rounding.**
  - CPU: a logical-core-weighted mean of the host-wide percentages.
  - GPU: the mean over all reported adapters.
  - Both are rounded to 10% steps, halves up, after clamping each value to 0–100.
  - Memory: used memory (UDCS's and in total), each node clamped to its own RAM, summed and given as a percent of the counted nodes' total RAM, in 10% steps like CPU.
  - `occupancy.in_use_locally`: nodes whose `interactive_state` is `active`. `locked`, `idle` and `no_user` are not in use.
  - `nodes_reporting`, `occupancy.of_nodes` and `jobs_running` (jobs in state `running` on counted nodes) are rounded to the nearest 5, like `in_use_locally`. The result is `0` only when the true count is 0, and otherwise at least 5.
- **Freshness.** Each node's latest heartbeat, about every 15 s. The controller reuses the computed `utilization` block for up to 15 s per process, so polls closer together than that return the same block; the other summary fields are always current. No history is kept.
- **Not covered by suppression.** The pre-existing `total_memory_bytes` and `available_memory_bytes` are exact sums over online nodes, so with few nodes online they show one PC's exact free memory. See T54.
- **Setting.** `UDCS_SUMMARY_MIN_NODES` (k), default `5`, range 2–1000. Threat model: T54.

## Agent endpoints

| Method & path | Auth | Purpose | Status |
|---|---|---|---|
| `POST /agent/enroll` | lab enrollment key in body, rate-limited | `{enrollment_token, protocol_version, inventory, requested_name?}` → `{node_id, node_credential, heartbeat_interval_seconds, admin_state}`; `admin_state` is `pending` unless the key auto-approves | [implemented] |
| `POST /agent/heartbeat` | node credential | `{protocol_version, telemetry, inventory_fingerprint}` → `{heartbeat_interval_seconds, inventory_required, admin_state, protection_policy, rotate_credential}` | [implemented] |
| `POST /agent/credential/rotate` | node credential | → `{node_credential}`; the old credential stays valid until the new one is first used | [implemented] |
| `PUT /agent/inventory` | node credential | `{inventory}` → 204 | [implemented] |
| `POST /agent/jobs/sync` | node credential | `{protocol_version, reports[], capacity}` → `{assignments[], cancel[], acknowledged[], lease_seconds}`; reconciling and idempotent; see [execution-pipeline.md](../architecture/execution-pipeline.md) | [implemented] |
| `PUT /agent/jobs/{id}/checkpoint` | node credential, current attempt | `{attempt, version, units_done, sha256, payload_b64}` → 204. Atomic and validated (hash, catalog consistency, monotonic progress and version); 409 if stale or fenced, 422 if corrupt | [implemented] |
| `GET /agent/jobs/{id}/checkpoint?attempt=N` | node credential, current attempt | → `{version, units_done, sha256, payload_b64}`; 409 for any node but the current assignee | [implemented] |

## Settings that affect the API

| Variable | Default | Effect |
|---|---|---|
| `UDCS_TRUSTED_PROXIES` | empty | JSON list or comma-separated IPs or networks (a bare IP is /32 or /128) of the portal/console hosts whose `X-Forwarded-For` is believed. When the TCP peer is trusted, the client IP is the rightmost entry that is not itself trusted; otherwise the peer, and the header is ignored. It keys the login rate limiter and is recorded as audit `client_ip`. Empty keeps the pre-W1 behaviour. IPv4-mapped IPv6 entries and networks wider than `/8` (IPv4) or `/32` (IPv6), `/0` included, are refused at startup; the parsed list is logged at INFO, with a warning for IPv4 wider than `/24` or IPv6 wider than `/64`. `udcs-controller serve` runs uvicorn with `proxy_headers=False`, so uvicorn's `FORWARDED_ALLOW_IPS` has no effect. |
| `UDCS_LOGIN_ATTEMPTS_PER_IP_PER_MINUTE` | 100 | Failed sign-ins one client address may make per minute across all usernames; further attempts get 429. Successful sign-ins do not count. |
| `UDCS_SUMMARY_MIN_NODES` | `5` | k for [Pool utilization](#pool-utilization-g1). |
| `UDCS_BODY_IDLE_TIMEOUT_SECONDS` | 30 | Longest wait for the next piece of a request body (408). |
| `UDCS_BODY_MIN_BYTES_PER_SECOND` | 16384 | Slowest average rate for a body: all the waiting together may last the idle timeout plus the bytes received at this rate (408). |
| `UDCS_BODY_BUFFER_BYTES` | 268435456 (256 MiB) | What all requests together may hold of bodies beyond the first 64 KiB of each (503 with `Retry-After`). Startup fails if it is smaller than the largest body the package policy allows. |
| `UDCS_HEADER_TIMEOUT_SECONDS` | 10 | A connection that has not sent complete request headers within this time is closed, and so is one that has not finished its TLS handshake. |
| `UDCS_MAX_CONNECTIONS` | 1000 | Open connections, idle ones included (uvicorn `limit_concurrency`); further requests get 503. |
| `UDCS_MAX_CONNECTIONS_PER_ADDRESS` | 64 | Open connections from one address; more are dropped. Exempt: this host, and `UDCS_TRUSTED_PROXIES`. **A portal or console on another host must be listed there.** |

## Request limits

Largest request body per route: bytes, and JSON values. More of either is 413. Bytes are checked on the declared `Content-Length` or, without one, as they arrive; values are counted as the bytes arrive, before anything is parsed.

| Route | Bytes | JSON values |
|---|---|---|
| `POST /auth/login`, `POST /setup/first-admin` | 8 KiB | 65,536 |
| `PUT /blobs/uploads/{id}`, `PUT /agent/blobs/uploads/{id}` | `chunk_bytes` (8 MiB) | not JSON |
| `POST /packages` | `max_manifest_bytes`, at least 4 MiB (16 MiB) | 4 × the larger of `max_files` and `max_environment_files`, 16,500, ⅔ of `max_config_bytes` and 1,000 (261,191) |
| `PUT /agent/jobs/{id}/outputs` | the same | 4 × `max_output_files` + 1,000, at least 65,536 |
| `POST /admin/nodes/{id}/exposure-audits` | the same | 1,201,000 (200,000 findings of 5 members) |
| `POST /agent/jobs/sync`, `PUT /agent/jobs/{id}/checkpoint` | 4 MiB | 65,536 |
| every other route, enrollment included | 256 KiB | 65,536 |

**What counts as a value:** every `[`, `{` and `,` outside strings. That is one for each object or array and one between members, so it bounds the values the body can hold. Punctuation inside strings (file names, log lines, registry keys) costs nothing. The limits follow the package policy and leave room for the largest body each schema allows.

**A parsed body must be UTF-8.** A NUL byte, as in UTF-16 or UTF-32, is 400.

**Above 256 KiB the credential and permission come first.** On the routes in the table that allow more, a request that declares more than 256 KiB, or declares no length, has its session token or node credential, and for a user the route's permission, checked before any of the body is read: 401 or 403, the same answer the route itself would give. The route then authorizes as usual. A request that declares 256 KiB or less is held to 256 KiB. It is not checked first, and is held to 65,536 values, unless it declares more than 64 KiB on a route that allows more values: then the credential and permission are checked first and the route's own count applies. A client that is still sending when it is refused should read the answer; what it sends afterwards is discarded, and the connection is closed if that takes longer than `UDCS_HEADER_TIMEOUT_SECONDS`.

**422 for an invalid request** is `{"detail": [{"type", "loc", "msg"}, ...]}`, at most 20 errors. The rejected input is not echoed (FastAPI's default `input`, `ctx` and `url` are left out). In a long list only the first bad item is reported, and an object with more than 16 unknown members gets one error for all of them. (Routes that report a single message, such as `POST /packages`, still return `{"detail": "..."}`.)

A refused or timed-out request can be sent again; uploads resume from the last accepted chunk.

## Schema snapshot

`docs/api/openapi.json` is the committed OpenAPI schema (canonical JSON: sorted keys, 2-space indent, LF). A test fails when the code and the file differ. If the change is intended, regenerate and review the diff, because a backend rename can break the portal and console view-models:

```
uv run python tools/openapi_snapshot.py          # rewrite the snapshot
uv run python tools/openapi_snapshot.py --check  # exit 1 and show the diff if it is stale
```

## Health

| Path | Purpose |
|---|---|
| `GET /healthz` | process liveness (no DB) |
| `GET /readyz` | DB reachable → 200, else 503 |

## Status codes the agent acts on

| Code | Agent behaviour |
|---|---|
| 2xx | success |
| 401 / 403 on node endpoints | credential invalid or node revoked → stop heartbeating, **pause all UDCS work** (persisted), keep local protection running |
| 422 / other 4xx | protocol bug → log, back off, retry |
| 429, 5xx, network error, timeout | controller unavailable → exponential back-off with jitter, capped at 300 s |

## Protocol version 2 (Milestone 1.5)

Version 1 agents are rejected with HTTP 400. There is no deployed fleet, so the controller does not support both versions. Changes:

- `telemetry.user_idle_seconds` is **removed**. Raw input timing never leaves the machine.
- `telemetry.interactive_state` is one of `no_user | locked | idle | active` (coarse, privacy-preserving).
- `telemetry.usage` splits CPU, memory and GPU into `total / udcs / non_udcs`. **`non_udcs` is not "the student"**: it includes Windows and unrelated services.
- `telemetry.protection` reports the local level, coarse reasons, workload counts and the governor's own overhead.
- The heartbeat response carries `protection_policy`. The agent enforces the **stricter** of that policy and its local floor, field by field, so the controller can only tighten protection.

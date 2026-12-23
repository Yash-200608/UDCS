# UDCS web interfaces: design specification (v0.1, approved 2026-11-29)

## Context

UDCS has a working controller REST API (`/api/v1`) and two CLIs, but no graphical interface. The founder wants two separate web applications on the existing API:
- a **researcher/student portal**, which comes first: it should make distributed computing usable without the CLI;
- an **IT operations console**.

Both must be production-quality. They must keep the CLI working, duplicate no backend logic, bypass no authorization, and keep user-code execution disabled. The controller must not be exposed publicly. The work happens in a separate worktree and branch, because another session is developing the backend in the main checkout.

**Approved so far (founder):**
- **Architecture:** a FastAPI backend-for-frontend (BFF) per app, with Jinja templates and vendored htmx. No React, Vite or Node. Controller tokens stay on the server, and the browser gets an HttpOnly cookie. The apps reuse `udcs_client` and `udcs_shared`.
- **Projects:** no new storage. A project is a local folder with `udcs.toml`, and the registered package is the durable record.
- **Controller additions in this branch:** trusted proxy, OpenAPI snapshot, G1 (pool utilization), G2 (pending packages), G3 (keyset paging).
- **Visual direction:**
  - Portal: Concept C's job journey is the primary storytelling element. Concept A's isometric pool is the Home centrepiece only, and should be impressive enough for presentations. Concept B's typography and restraint apply throughout. Other pages use simpler visuals.
  - Console: Concept D.
  - No generic Bootstrap cards.
- **Verification before building:** every status, transition and metric shown must be supported by real backend data. No implying automatic pause or resume unless it is implemented and verified.
- **Subagent routing** per `CLAUDE.md`: scout for reads, worker for routine edits and tests, architect for design and security.

**Correction to my own earlier mockup (Concept C).** It said "A student sat down" and "Verified result". Both overclaim:
- The controller never tells a job *why* it paused.
- The catalog checksum proves only that each unit was counted once, not that the work was done.

The spec below fixes both (rules H1–H3).

Claim labels used below:
- **[V]** verified fact from the code (2026-11-29).
- **[A]** assumption.
- **[P]** proposed design.
- **[T-inj]** implemented and tested with injected signals only, not on a real lab PC.
- **[F]** future possibility.

---

## 0. Code findings that shape the design

**What actually happens when a student becomes active [V, T-inj]**
- The node moves to level `shared`.
- CPU-class jobs are **throttled** to a 50% machine cap. Throttling also happens at `away`, when nobody is active.
- Memory, disk and GPU-class jobs are **paused** with a real `SuspendThread`; GPU jobs first get a 2 s cooperative window.
- Pause and throttle can also come from resource pressure, maintenance, a presentation or full-screen app, or an emergency pause.

**Resume [V, T-inj]**
- Resume is automatic once the job's class is allowed again: 120 s of grace, then 30 s of calm, plus another 30 s for GPU and disk jobs.

**Eviction [V, T-inj]**
- Triggers: memory critical, the job over its memory budget, or a memory or GPU job paused for more than 600 s.
- The job checkpoints, then restarts on the **same** node from its local checkpoint.
- Eviction **never requeues**. The controller keeps the job in `running` with `local_state=evicted`.

**What has been verified [V]**
- All of the above is tested only with injected signals on real Job Objects.
- None of it is verified through the controller end to end, or on a real lab PC with a real student.
- No test asserts that `paused`, `throttled` or `evicted` arrive at the controller.

**Log lines and checksum [V]**
- Job logs include agent events such as `paused`, `resumed`, `evicting:<reason>`, `evicted_checkpointed` and `evicted_killed`.
- Throttling and level changes are never logged.
- Logs are ordered by id, agent lines are capped at 500 per job, and the agent's event buffer is in memory, so it is lost when the agent restarts.
- `verified` on a catalog result is always true once the job has succeeded.

**What the API doesn't provide [V]**
- **No "my packages" endpoint.** Projects are derived from `JobOut.package`.
- **No per-job report timestamp.** A stale `local_state` cannot be detected (see O4).
- **No forced credential rotation endpoint.**
- **No password-change endpoint.**

**Contrast and browser caveats [V]**
- `#2F7BF0` with white text is about 4.0:1, which fails WCAG AA. The action colour is split into three tokens.
- The `#2A3A5C` border is about 1.5:1, which fails the 3:1 required for control boundaries. A new `--border-strong` token is `#5B6F95`.
- htmx caches pages in `localStorage` by default, so `historyCacheSize: 0` is set.

**Doc and code disagreements [V]**
- `node-operating-model.md` says an evicted job may resume on another node, and mentions an `INTERRUPTED` state.
- It also says GPU jobs aren't suspended, and gives different hysteresis timings.
- `execution-pipeline.md` lists log strings that differ from the real ones.
- These are backend docs, outside this branch. Raised separately.

---

## 1. Honesty rules

Each rule is enforced by a view-model or template test.

| ID | Rule |
|---|---|
| H1 | Never attribute a pause or slowdown to a person. The words "student", "someone is using" and "user returned" are banned from portal copy, and a test scans the rendered output of every `(state, local_state)` combination. |
| H2 | A pause names the mechanism, not the cause. **"Paused on the lab machine. The machine's safety rules require UDCS to pause right now. Your job keeps its progress."** The "Why?" detail lists every possible cause and ends with "UDCS does not report which one applied to your job." The resume wording depends on O2. |
| H3 | Catalog results say **"Checksum matched: every unit accounted for once."** The detail explains that this does not prove the work was computed. No shield or seal icon. |
| H4 | Package outputs say "Files match their recorded SHA-256 fingerprints." The detail explains that this does not prove the results are correct. |
| H5 | Journey steps appear only for states the API reports. Throttling is shown only as the current state, never in history. |
| H6 | History comes only from logs. It is marked incomplete when the 500-line cap is hit, and a standing footnote says the machine's events can have gaps. |
| H7 | Every `local_state` text carries "as last reported by the lab machine (about every 15 s)". |
| H8 | No synthetic liveness: no count-up numbers and no progress interpolated between polls. Cyan and motion appear only while a real running, throttled or checkpointing state is reported. |
| H9 | Disabled features say so plainly, in visible text taken from `GET /deployment`. |
| H10 | The portal never shows hostname, lab or node_id. Hero cubes carry no per-machine mapping (threat-model row T27). Output from a user's own package job is shown as the program wrote it, except that file paths are replaced with <path>. |
| H11 | "Students always come first" is not shown as product copy until M1.5 is accepted (see O3). |
| H12 | Errors show the sanitized controller `detail` plus "Reference: <X-Request-ID>". |

---

## 2. Job journey component

**Steps for catalog jobs**

| Step | Lit when | Data |
|---|---|---|
| J1 Submitted | always | `created_at`, log line `submitted:` |
| J2 Waiting for a machine | `queued`, or any later state | `requeues`, log line `requeued:` |
| J3 Assigned | `assigned` or later | log line `assigned (attempt n…)` |
| J4 Working | `running` | `local_state`, progress, units, agent log lines |
| J5 Result | `succeeded` | `GET /jobs/{id}/result` |

The terminal alternatives are failed and cancelled. Package jobs (disabled today) add "Project registered", "Preparing files" (`staging`) and "Sending outputs" (`uploading`).

**Copy per state [P]**

| State | Headline and wording |
|---|---|
| queued | "Waiting for a lab machine" |
| queued after a requeue | "Back in the queue", with the reason and "continues from {u} units" or "starts again from the beginning" |
| assigned | "Assigned to a lab machine" |
| running / waiting | "On hold on the lab machine" |
| running | progress bar and units |
| throttled | "Running at reduced speed" (the machine is limiting UDCS's processor time) |
| paused | H2 |
| checkpointing | "Saving progress" |
| evicted, after `evicted_checkpointed` | "Stopped for now. The machine needed its memory back; your job saved its progress and will restart from there **on the same machine**" |
| evicted, after `evicted_killed` | "Stopped for now", with a restart from the last saved checkpoint or from the start **[A: verify in W2]** |
| completed or failed locally | "Finishing" / "Attempt failed" |
| succeeded | H3 or H4 |
| failed | sanitized error, exit code and number of failed attempts |
| cancelled | "Cancelled by {username}" |

**Interruptions on the J4 work strip**

An SVG strip runs from `started_at` to `finished_at` (or now). Python computes the x positions from log timestamps.

| Log evidence | Drawn as |
|---|---|
| `paused`…`resumed` | amber hatched gap with its duration |
| `evicting`→`evicted_*`→`started` | orange break, "Stopped (memory)" |
| `requeued:` | a loop back to J2 with an "Attempt n" chip |
| `resumed from central checkpoint` | a "Continued from {u} units" flag |
| `attempt n failed` | red tick |
| unmatched pair | open-ended to "now" if it agrees with the current state, otherwise a "Not reported" segment |

**Staleness.**
- If the BFF can't reach the controller for more than 30 s, the region desaturates, motion stops, and a banner reads "Can't reach UDCS since …".
- If the logs request fails, the strip renders from `JobOut` alone, with "History unavailable".
- A footnote says that if a lab machine stops responding, UDCS notices within about 2 minutes and moves the job.

**Evidence level per transition**

| Transition | Status |
|---|---|
| queued, assigned, running, terminal | **tested** |
| requeue | **tested** (controller) |
| running ↔ throttled, paused, waiting | **[T-inj] only** |
| checkpointing → evicted → running | **[T-inj]**, resume latency unmeasured |

No copy promises timing. "Resumes in N s" is banned.

---

## 3. Home: the isometric pool hero

**What it encodes**
- Cubes: online (lit), maintenance (violet), offline (dim and outlined). Counts come from `/resources/summary`.
- Pending approvals appear as text only.
- A platform caption gives cores, memory and GPUs.
- A **cyan link with flowing dashes** runs from a "You" glyph **to the platform, never to a cube**. It appears only while one of the viewer's own jobs is running, throttled or checkpointing.
- Pool-wide activity appears as a number tile, and only when G1 isn't suppressed. It is never animated.

**Why cyan follows the viewer's own work.** The viewer is entitled to that data, so it leaks nothing. Pool-wide running counts would be suppressed on small fleets. And because the link ends at the platform, the UI can't imply which machine runs a job.

**Layout.**
- Cubes are ordered by status, then row-major. A caption says: "Blocks show counts, not physical machines or their locations."
- Up to 64 machines: one cube each. `cols = ceil(√N)`, 2:1 dimetric projection, fixed viewBox 640×360.
- More than 64: cubes are bucketed, with "1 block = up to b machines". Exact counts always appear in the tiles.
- N=0 shows an empty platform.
- **Today (1 PC):** one centred cube with an honest caption.

**Rendering.** A pure function, `udcs_portal/svg/iso.py: pool_scene(counts, own_running)`, returns integer point strings and CSS classes, and is unit-tested. A Jinja macro emits the `<svg role="img">` with `<title>`/`<desc>` and a visible figcaption. Animation is a static CSS class added server-side.

**Presentation view.** `?view=present` uses larger type and hides the username and job names. It still requires sign-in, and polls don't extend the 30-minute idle timeout.

**Other modes.** Below 640 px the hero becomes a dot strip. Under reduced motion the link is solid with a "Running" label.

---

## 4. Design system

**Tokens** in `web_common/static/tokens.css`:

| Group | Values |
|---|---|
| Base | canvas `#0A1020`, rail `#070B15`, surfaces `#0F1A2E`/`#14213A` |
| Borders | `#1C2A45`/`#2A3A5C`, **strong `#5B6F95`** |
| Text | `#E6EDF7`/`#9FB0CF`/`#7F92B3` |
| Action | `#2F7BF0` for focus and large fills; **`#2563EB` for button fills**; **`#5B9BF8` for link text** |
| UDCS working now | **`#22D3EE`**, used for nothing else |
| Status | admin `#7C6BE0`, ok `#34D399`, held `#F2B544`, protected `#EC835A`, danger `#E5484D` |

- Status text goes only on the canvas. Pills use a `--text-1` label with a coloured icon and border.
- A pytest computes the WCAG ratio of every declared text/background pair.
- **Type:** Space Grotesk 500 for display (28/22), Inter 400/500 for the UI (15/13/12/11), JetBrains Mono with tabular figures for numbers. All self-hosted woff2 (OFL; licences confirmed when vendored).
- **Spacing and shape:** 4 px spacing steps; radius 6/10/14; motion 150/250 ms with `cubic-bezier(.2,.8,.2,1)`; everything off under reduced motion.
- **Icons:** a subset of about 40 Tabler icons (MIT) as one hashed SVG sprite. The source commit and the htmx SHA-384 are recorded in `static/vendor/VENDORED.md`.
- **htmx config:** `allowEval:false`, `allowScriptTags:false`, `includeIndicatorStyles:false`, `historyCacheSize:0`, `selfRequestsOnly:true`. This means no `hx-on` and no trigger filters.

**Component inventory** (CSP-safe technique in brackets):
- **App shells:**
  - Portal top-nav with a stale-banner slot.
  - Console 56 px icon rail with attention badges.
- **Values:**
  - Stat tile, including a "Hidden on small pools" variant.
  - Meter (`<meter>` / `<progress>`).
  - Status pill: icon, label and a class per state.
- **Visualisations:**
  - Journey and work strip (SVG attributes).
  - Pool hero and dot strip.
  - Fleet map: tiles by lab, coloured by protection level; offline outlined, maintenance violet, pending dashed; heartbeat older than 30 s hatched. Tile size classes are chosen server-side.
  - Usage split bar: UDCS in cyan, "Other: OS and apps" neutral, then free; "Not reported" when usage is None (SVG `rect width`).
- **Lists and logs:**
  - Data table with bordered rows and an "Older →" keyset link.
  - Log viewer with follow, a source chip, attempt dividers and a partial notice (htmx `beforeend`; autoscroll in `ui.js`).
  - Attention item.
- **Dialogs and forms:**
  - Confirm dialog, with typed confirmation checked **server-side** (`<dialog>` plus a no-JS confirm page).
  - One-time secret reveal: POST response only, `no-store`.
  - Form field with inline server errors and an error summary.
- **Feedback:**
  - Toast (htmx OOB, `aria-live`).
  - Empty, loading, error and stale states.
- **Scripting:** `ui.js` stays under 200 lines and covers only folder upload, log autoscroll, dialog focus and copy.

---

## 5. Pages

**Polling** is server-driven. Each partial returns `hx-trigger="load delay:{n}s"`, with back-off 2→30 s (±20% jitter), reset on any change. A terminal job returns HTTP 286 to stop polling (**[A]**, confirm on the pinned htmx). Job polls go to `GET /jobs/{id}`, because that endpoint reaps leases.

**Portal (`udcs-portal`)**

| Route | Content |
|---|---|
| `/signin`, `/signout` | 401 → "Username or password is wrong". 429 → "wait a minute". |
| `/` Home | Data: summary, `/jobs?limit=5`, `/deployment`. Hero polls every 30 s; recent jobs use back-off; stat tiles. Empty → "Run a demo job". |
| `/projects` | "Projects you've run", derived from job package digests via `GET /packages/{d}`. |
| `/projects/new` | Form with environment and dataset pickers. Live `udcs.toml` preview (`spec.render_spec`), download, per-field `SpecError` messages. |
| `/projects/open` | Folder upload (`webkitdirectory`), with caps from `/packages/policy`. |
| `/projects/w/{wid}` | `check_offline` + `check_online` report. Dependencies: environment picker, pins checked against the lock (`environment_problems`), datasets, rewritten with `write_spec`. Register (ChunkedUploader → `POST /packages`, digest asserted). **Submit is disabled with H9 text** while `user_code_enabled=false`. |
| `/pool/try` | Catalog workload form: kind, units, memory_mb, name. Priority is hidden. |
| `/jobs` | Table with a state filter and "Older →" (G3). |
| `/jobs/{id}` | Journey, log viewer, a facts panel and cancel (with confirmation). 404 for other users' jobs. |
| `/jobs/{id}/result` | H3/H4 panel. Outputs table with sha256 prefix and size. Verified download (§6). |
| `/catalogue` (`/{digest}`) | Approved environments and datasets, with lock and files. |
| `/account` | Name, role, session expiry, sign out. "Ask UDCS IT" for password changes. |

**Console (`udcs-console`)**

The console is admin-only. A non-admin sign-in shows a message and is immediately logged out at the controller; the controller enforces this anyway.

| Route | Content |
|---|---|
| `/` Overview | Attention queue, fleet map, jobs by lab (`node_id`→lab join), audit feed. Polls every 15 s. |
| `/nodes` | Grouped map and table with filters. |
| `/nodes/{id}` | Inventory; usage split bars; protection level, reasons and counts; heartbeat age; read-only credential panel; user-code eligibility and exposure audits. Actions: approve, active/maintenance, **typed revoke**, user-code grant/withdraw with reason (the 409 reason is shown verbatim), upload audit JSON. |
| `/approvals` | Pending nodes and G2 packages. |
| `/keys` | Create with a **one-time reveal**; revoke. |
| `/users` | Create, role, display name, **typed deactivate**. |
| `/jobs` | All jobs with node and lab (G3); cancel. |
| `/packages` | G2 manifest and approve. |
| `/audit` | Action filter and G3 paging. |

---

## 6. Component architecture

```
web_common/src/udcs_web_common/
  settings.py   WebSettings: controller_url, ca_bundle, public_origin, host=127.0.0.1, port, ssl_*, idle_minutes=30,
                max_sessions, tmp_dir, max_concurrent_transfers=4, log_json
  app.py        create_web_app(): middleware order request-id → security headers → host check → session → CSRF → error map
  sessions.py   in-memory SessionStore (sid=token_urlsafe(32) → token, user, expires_at, last_active, csrf, poll state,
                workspaces); rotate(); idle sweep → POST /auth/logout; shutdown logs out every session
  csrf.py       synchronizer token (form field + hx-headers) + Origin == public_origin + Sec-Fetch-Site
  security.py   CSP, nosniff, Referrer-Policy, HSTS (TLS only), frame-ancestors, no-store
  controller.py one shared httpx.Client (CA-pinned, no redirects); per-request Api(token, send_token=True); forwards
                X-Request-ID; overwrites X-Forwarded-For with the browser peer
  errors.py     ClientError.status → 401 redirect (relative next= only) | 403 | 404 | 409/422 inline | 429 | stale banner
  assets.py     hashed static filenames, immutable caching
  logging.py    redaction filter (udcs_s_*, enrollment secrets, Cookie/Authorization, sid)
  viewmodels/   format.py, status.py     templates/ base + macros     static/ tokens.css, base.css, ui.js, icons.svg,
                fonts/, vendor/htmx.min.js, VENDORED.md
  serve.py      --host/--port/--ssl-*; refuses non-loopback without TLS (is_loopback moved to udcs_shared); workers=1
portal/src/udcs_portal/   app, settings (UDCS_PORTAL_), cli (`udcs-portal serve`), routes/{auth,home,projects,pool,jobs,
                          results,catalogue,account}, viewmodels/{journey,jobs,home,projects}, svg/iso.py, workspace.py
console/src/udcs_console/ app, settings (UDCS_CONSOLE_), cli (`udcs-console serve`), routes/{auth,overview,nodes,
                          approvals,keys,users,jobs,packages,audit}, viewmodels/{fleet,node,attention,audit}
```

- **Pages and partials.** Each page includes its partials. A route returns the partial when the request comes from htmx (`HX-Request`), otherwise the full page. One view-model feeds both. Polling requests don't refresh the idle timer.
- **`udcs_client` refactors, backward compatible.** `ClientError(status=…)`; `Api(send_token=False, relogin_hint=…)`; `jobs_page`/`audit_page`; new `udcs_client/admin.py: AdminApi`. **The `client/tests` suite must pass unchanged.**
- **Folder upload:**
  1. `ui.js` sends `webkitRelativePath` (W0 spike; the CLI `udcs push` is the fallback).
  2. The upload is streamed under the policy caps and aborted at the first overflow.
  3. Every path goes through `path_problem()` plus a resolve-inside check, into a random temp dir with a 1 h TTL, deleted at sign-out.
  4. Then `check_offline`/`check_online` → `ChunkedUploader` → `register`, with the digest asserted.
  5. Uploads run behind a concurrency semaphore. Starlette form limits are set explicitly.
- **Verified downloads.** `check_outputs` → `download_verified` to a temp file **completes before the first byte reaches the browser**. Then a `FileResponse` as an attachment with `nosniff`. A mismatch returns an error page and sends nothing.
- **Dependencies.** Two new runtime dependencies only: `jinja2` and `python-multipart`, both pinned.

---

## 7. Controller additions (approved scope)

| Item | Shape | Tests |
|---|---|---|
| Trusted proxy | `UDCS_TRUSTED_PROXIES: list[network] = []`. When the peer is trusted, use the rightmost X-Forwarded-For entry that isn't trusted; otherwise use the peer. Used for the login limiter key and audit `client_ip`. Off by default, so behaviour is unchanged. | spoofed header from an untrusted peer is ignored; chains, IPv6, malformed values; limiter and audit use the real IP |
| OpenAPI snapshot | `docs/api/openapi.json` + `tools/openapi_snapshot.py --write` | equality test that names the regeneration command on failure |
| G1 (reconciled 2026-11-29) | `ResourceSummary.utilization = {suppressed, k, nodes_reporting, cpu: {udcs_percent, total_percent}, memory: {udcs_percent, total_percent}, gpu: {suppressed, gpus_reporting, udcs_percent, total_percent}, occupancy: {in_use_locally, of_nodes}, jobs_running}`. **Aggregate only. Never per node, never per lab, no identities.** Details below the table. | k−1 suppressed / k shown, separately for GPU; cores-weighted CPU mean; occupancy rounding; a node without `usage` is excluded and counted out of `nodes_reporting`; no node identity, hostname, lab or per-node value in a student's response body; values at n=k−1 and n=k compared so suppression can't be bypassed through the GPU sub-block |
| G2 | `GET /admin/packages?state=pending&kind=&limit=&before=` → `{items[digest, kind, name, version, owner_username, created_at, total_bytes, file_count], next_cursor}`. ManageJobs. Environments and datasets only. | 403 for researchers; approved packages excluded; paging |
| G3 | `?before=<opaque>` on `/jobs` and `/admin/audit-events`. The cursor is base64url of `{t, id}`; `X-Next-Cursor` and `Link` headers; **bodies stay bare lists**. Keyset predicate `(created_at, id) < (t, id)` (a row-value comparison, equal to `created_at < t OR (= t AND id < id)`). Migration 0008 adds `ix_jobs_owner_created_id` and `ix_audit_created_id` to both models and migrations. | no gaps or duplicates under equal timestamps (frozen clock); invalid cursor → 422; CLI unchanged; SQLite and PostgreSQL |

| G4 (approved 2026-11-29) | `JobOut.last_report_at: datetime \| null`, set when the controller applies the assigned node's sync report. Migration 0008 adds the column. This is controller bookkeeping only, with no node identity. The journey shows "last reported N min ago" and switches to a stale treatment when the value is older than 2 sync intervals. | set on report, unchanged by an unrelated node's sync, cleared on requeue, null for queued jobs |

**G1 privacy design (founder requirement: aggregate CPU, GPU and occupancy; no node-level or individual presence).**
- **Who counts.** Only online, ACTIVE-admin nodes whose latest telemetry validates and carries `usage` are counted. That is `nodes_reporting`, rounded to the nearest 5 like `of_nodes` (which equals it).
- **Suppression.** If `nodes_reporting < k`, `suppressed=true` and every value is null. k comes from `UDCS_SUMMARY_MIN_NODES`, default 5. The GPU block has its own threshold: it is suppressed when fewer than k nodes report GPU usage.
- **CPU.** A logical-core-weighted mean of `usage.cpu_percent.udcs` and `.total`, rounded to 10% steps.
- **Memory.** `usage.memory_bytes.udcs` and `.total`, each node clamped to its own RAM, summed and given as a percent of the counted nodes' total RAM, rounded to 10% steps like CPU (security review of W1, M3; whole GiB was replaced because a sum in bytes moves by exactly one node's usage when that node joins or leaves).
- **GPU.** The mean over all reported adapters (`usage.gpus[].utilization_percent`), rounded to 10% steps. Adapter LUIDs are never exposed.
- **Occupancy.** `in_use_locally` counts nodes with `interactive_state == active`, rounded to the nearest 5 machines, and floored to 0 only when the true value is 0. `of_nodes` is `nodes_reporting`, rounded the same way.
  - The UI says "about 10 of about 40 lab computers are in use by people right now". It never says which ones, and the portal never shows occupancy per lab.
  - `locked`, `idle` and `no_user` count as not in use.
  - Residual risk: with exact k, rounding, and one node changing state between two polls, a determined user can infer that *some* machine changed. They cannot learn which one, because the summary carries no identities. This goes in the threat model as a new row.
- **Freshness.** Values come from each node's latest snapshot, which the controller already uses for online status. The controller reuses the computed block for up to 15 s per process (app clock), so rapid polls see one value. The UI labels them "as of the last report from each computer (about every 15 s)". No history is stored, so there are no charts over time.
- **Today.** With 1 PC, every G1 value is suppressed and the portal shows "Pool activity appears once at least 5 computers report". That is honest, not broken.

**Migration and OpenAPI drift safety (founder requirement).**
- **Base.** The backend branch keeps moving in the main checkout. Its local tip was `ec44633` on 2026-11-29, ahead of my original base `8a531d7` and ahead of `origin`. The Alembic head was `0007_exposure_audits`.
- **Worktree.** The worktree is created from the **current local tip of `feature/udcs-background-agent-m15`** at the moment W0 starts. That SHA is recorded in the W0 report.
- **Before writing any migration (W1):**
  1. Re-read the backend branch tip.
  2. Rebase the worktree onto it.
  3. Run `uv run alembic heads` (or the repo's equivalent) and require exactly one head.
  4. Create the new revision with `down_revision` set to that observed head, never an assumed number.
  5. Keep all W1 schema changes (G3 indexes, G4 column) in **one** migration, so a later renumbering touches one file.
  6. The models-equal-migrations check and a downgrade/upgrade round trip must pass on SQLite and PostgreSQL.
- **If the backend adds a migration while W1 is in flight:** rebase again and re-point `down_revision`. Never merge two heads. The new tests catch a broken chain.
- **OpenAPI.** The snapshot is regenerated after every rebase. Any diff in **backend-owned** paths is reviewed, not blindly accepted: the web apps' view-model tests run against the live schema, so a backend field rename fails them. The snapshot test's failure message names the regeneration command and says to check the web view-models.
- **Never touched:** the main checkout, the backend branch, and any commit on the backend branch. Merging the web branch back is a separate, founder-approved step.

Threat model: add rows for the web BFF (XSS, CSRF, session fixation, clickjacking, open redirect, upload traversal, presence inference).

---

## 8. Implementation steps

### Worktree
`git worktree add ../UDCS-web -b feature/udcs-web-interfaces <current local tip of feature/udcs-background-agent-m15>` (it was `ec44633` on 2026-11-29; it is re-read at W0 start). The main checkout is never touched.

**Real-machine validation stays separate from product claims.**
- Pause, throttle, evict and resume are **[T-inj]** (injected signals on real Job Objects), and the UI never presents them as a guarantee.
- The H2/O2 copy says "designed to continue on its own… still being validated on lab machines".
- H11/O3 hides "students always come first" until M1.5 is accepted on a real machine.
- No milestone report lists these behaviours as verified.
- The W2 SimulatedNode tests check that the **UI renders reported states correctly**. They are not evidence that the agent behaves correctly on a lab PC, and milestone reports will label them that way.

**Subagent routing (founder rule; agents defined in `.claude/agents/`).**

| Agent | Model / effort | Used for |
|---|---|---|
| `scout` | haiku/low, read-only (Read, Grep, Glob, Bash) | Every pure lookup: re-reading the backend tip and Alembic head before W1, finding call sites before a refactor, checking the pinned htmx/Starlette features (286 stop-polling, form limits), listing test fixtures. Never edits. |
| `worker` | sonnet/medium | Well-specified implementation with tests: uv package scaffolding, tokens.css and the contrast test, vendoring fonts, icons and htmx with recorded hashes, base templates and macros, the `udcs_client` refactor (with `client/tests` unchanged), G2, G3 and G4 with their migration, the OpenAPI snapshot tool, view-models with table-driven tests, individual pages built against an already-defined component and view-model. Each worker brief names the files, the spec section and the acceptance tests, and asks for a diff summary plus the test output. |
| `architect` | opus/high | Design and security-critical or unclear-scope work: the session, CSRF and security-header middleware; trusted-proxy parsing; the G1 aggregation and privacy suppression; the folder-upload pipeline (traversal and caps); verified downloads; the journey state machine and work-strip derivation from logs; the isometric pool geometry; **a security review at the end of every milestone**, before its report. |

- **Done in this main session:** orchestration, worktree and git operations, quick reads and small edits, running the full test suite, browser screenshots, and the milestone report. Subagents never commit; I review each diff before committing.
- **No unmodelled agents:** `general-purpose` is not used. If it ever is, it gets `model` and `effort` passed explicitly per `CLAUDE.md`.

**Milestone reporting (founder requirement).** Every milestone report covers:
- the changes implemented;
- the exact test commands and their results;
- screenshots of the actual interface, taken in the built-in browser;
- remaining limitations;
- acceptance criteria still unmet.

**No next milestone starts while the current one has an unresolved acceptance failure.** Rebase onto the backend branch at each milestone, and treat the OpenAPI snapshot test as the drift alarm. Commit this spec as `docs/superpowers/specs/2026-11-29-udcs-web-interfaces-design.md`. Then write a detailed plan with `superpowers:writing-plans`, and execute with `worker` for well-specified steps and `architect` for security-sensitive ones.

### Milestones

| M | Scope | Acceptance (measurable) |
|---|---|---|
| W0 | Worktree; uv members (`web_common`, `portal`, `console`); client refactors; `is_loopback` moved; tokens, fonts, vendored htmx with hashes; base templates; `ui.js`; spikes on folder-upload filenames (Chrome, Edge, Firefox) and on SVG attributes under CSP | every existing suite passes unchanged; security and CSP-lint tests green; contrast test passes; sign-in and sign-out work against the in-process controller; spike results written up |
| W1 | Controller: trusted proxy, snapshot, G3, G2, G1 (k=5), G4 | new tests pass on SQLite and PostgreSQL; alembic head matches the models; CLI tests unchanged |
| W2 | Portal read path: Home and hero, Jobs, Job detail with journey and logs, Try the pool, catalog result | every row of the journey table is tested; a SimulatedNode run goes submit→succeeded through the BFF; hero renders at N=1 and N=500; screenshots reviewed by the founder |
| W3 | Projects: form, folder upload, validation, dependencies, register, disabled submit, verified downloads | mirrors the cases in `test_client_hostile_project.py`; a hash mismatch sends 0 bytes; the registered digest equals the local one; **W0 deferred item:** JS and plain folder upload verified with real directory selection, plus tests for `../evil.py`, absolute, nested, backslash and colliding (incl. case-only) names, proving nothing is written outside the session staging directory |
| W4 | Console: all pages and actions | every action has an integration test, including the 409 user-code refusal, typed revoke and the one-time secret; audit paging stays correct under equal timestamps |
| W5 | Hardening: accessibility, Playwright screenshots, operator guide, threat-model rows, DEVELOPMENT_STATUS, milestone review. **Demo deployment** (`tools/demo/`): its own controller and database on loopback, N simulated agents that enroll and heartbeat through the real API, and portal and console started with `demo=True`, which shows a permanent "Simulated fleet" banner. The launcher refuses to start against a non-demo database. | BFF added latency and RSS measured on the acceptance PC (targets <50 ms and <150 MiB, to confirm); keyboard-only pass of the main flows |

---

## 9. Verification

- **Unit tests:** journey output for every `(state, local_state)` × log pattern; iso geometry for N ∈ {0, 1, 2, 63, 64, 65, 500}; the H1 banned-word scan; H3/H4 wording.
- **Integration:** the real controller in-process via the `TestClient` transport, following `client/tests/conftest.py`, with `SimulatedNode` driving it to running, paused (injected), evicted, requeued and succeeded.
- **Security:**
  - Cookie flags and `__Host-` prefix; session id rotation.
  - CSRF and Origin rejection.
  - `udcs_s_` never appears in a response, header or log.
  - Idle expiry revokes the controller session.
  - Headers present on errors.
  - Non-loopback without TLS refused.
  - `next=` open redirect blocked.
  - XSS via job names and log lines.
  - Upload traversal and over-size uploads.
  - Hostile output manifest.
  - One-time secret gone on reload.
  - Non-admins refused by the console.
- **CSP lint:** no `style=`, no inline script, no `on*=` on any rendered page.
- **CI:** add the new tests to `testpaths`; `test-postgres` also runs the web tests (G3 keyset on PostgreSQL). Commands: `uv run pytest`, `uv run ruff check .`, `uv run ruff format --check .`.
- **Manual:** the built-in browser against a local controller over TLS, with screenshots at 1440, 768 and 375 px for each milestone.

---

## 10. Open decisions and risks

**Decided (founder, 2026-11-29):**
- **O1:** k=5, configurable.
- **O2:** pause copy is "designed to continue on its own… still being validated on lab machines". No timing promises and no mention of students.
- **O4:** add G4 `last_report_at`.
- **O7:** a separate simulated demo deployment with a permanent "Simulated fleet" banner, never in production.

Still on recommended defaults: **O3**, **O5** and **O6**.

| ID | Decision or risk | Recommendation |
|---|---|---|
| O1 | G1 minimum fleet size k before pool utilization is shown | k=5, configurable; never a presence field. Today it is always suppressed. |
| O2 | Resume wording while pause and resume are [T-inj] only | "Your job keeps its progress and is designed to continue on its own when the machine allows. This is still being validated on lab machines." No timing promises. |
| O3 | "Students always come first" as product copy | Hide it until M1.5 is accepted. |
| O4 | `last_report_at` on JobOut | **Decided: in scope as G4 (W1).** |
| O5 | "My packages" endpoint | Defer; derive projects from jobs. |
| O6 | Presentation view vs the idle timeout | Keep 30 minutes; polls don't extend it. |
| O7 | Presentations with a fleet of 1 | The hero is honest but sparse with one cube. Option: a separate **demo deployment** where SimulatedNode agents enroll against a real controller, labelled "Simulated fleet" in the UI. Never in production. |
| R1 | In-memory sessions | A restart signs everyone out. Graceful logout at shutdown. Accept for the pilot. |
| R2 | Single process (`workers=1`) | Capacity unmeasured; measure in W5. |
| R3 | Folder upload depends on `webkitRelativePath` and JS | W0 spike; `udcs push` is the fallback. |
| R4 | Double transfer and temp disk use | Semaphore, disk precheck, TTL sweep. |
| R5 | Governor narratives rest on injected tests only | Copy avoids timing promises. Revisit after M1.5 real-PC acceptance. |
| R6 | Vendored assets and two new dependencies | Pinned and hashed; quarterly review. |

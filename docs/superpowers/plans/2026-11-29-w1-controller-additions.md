# W1: Controller Additions Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development. Routing per `CLAUDE.md`: (A) = `architect`, (W) = `worker`. Subagents never commit; the orchestrating session reviews and commits.

**Goal:** Add the controller features the web apps need, with no behaviour change for the CLI or the agent:
- trusted proxy;
- G1 aggregate pool utilization with privacy suppression;
- G2 pending-package list;
- G3 keyset paging;
- G4 `last_report_at`;
- an OpenAPI snapshot that guards against drift.

**Architecture:** These are small additions to the existing FastAPI controller. G3 and G4 add **one** Alembic migration whose `down_revision` is the head observed at W1 start, **`0007`** (checked 2026-11-29 after merging backend tip `55f93c4`). Paging bodies stay bare lists, and the cursor travels in response headers.

**Tech stack:** FastAPI, SQLAlchemy 2, Alembic, pytest. SQLite runs locally and PostgreSQL 16 in CI.

**Spec:** `docs/superpowers/specs/2026-11-29-udcs-web-interfaces-design.md` §7 and §8 (migration and OpenAPI drift safety).

## Global constraints

- **No breaking changes.** Every existing test passes unmodified. In particular, `client/tests` (whose `jobs()` expects a bare list) and the controller tests stay green.
- **Migration.** Exactly one new revision, `0008_web_paging_last_report`, with `down_revision="0007"`. Models and migrations must match; the existing schema-vs-models check must pass. Downgrade and upgrade must round-trip.
- **Privacy.** No node identity, hostname, lab or per-node value appears in any response visible to students or researchers. G1's thresholds are `UDCS_SUMMARY_MIN_NODES` (default **5**) and a separate GPU threshold that uses the same k.
- **Trusted proxy is off by default.** With `UDCS_TRUSTED_PROXIES` empty, behaviour is byte-identical to today.
- **Cursor format.** Opaque base64url JSON `{"t": <ISO8601 created_at>, "id": "<uuid hex>"}`. A malformed cursor returns **422**. A forged cursor can only narrow the caller's own rows, because owner filters always apply.

## Review focus

1. **Equal `created_at` timestamps across a page boundary.** No row is lost or duplicated. Test with a frozen clock and more than a page of rows (Task 2).
2. **G1 at exactly k−1 and k reporting nodes, including GPU-only differences.** Below k, every value is null. Suppression can't be bypassed through the GPU block or the occupancy block (Task 4).
3. **A spoofed `X-Forwarded-For` from an untrusted peer.** It is ignored for the rate-limit key and for audit `client_ip` (Task 1).
4. **`last_report_at`.** It is set only by the **assigned** node's report for the current attempt. A fenced or stale report doesn't move it, and a requeue clears it (Task 2).
5. **A pending package listing a user package (`kind=package`).** It is never listed or approvable (Task 3).

---

### Task 1 (A): Trusted proxy

**Files:**
- Modify: `controller/src/udcs_controller/config.py`. Add `trusted_proxies: list[IPvAnyNetwork] = []` (env `UDCS_TRUSTED_PROXIES`, a JSON list or a comma-separated string).
- Modify: `controller/src/udcs_controller/core/request_context.py`. `client_ip(request) -> str`: if the TCP peer is inside a trusted network, take the rightmost `X-Forwarded-For` entry that is **not** trusted. Otherwise, or on any malformed value, use the TCP peer.
- Remove the strict xfail `test_controller_side_lockout_remains_until_w1_trusted_proxy` in `web_common/tests/test_signin_limiter.py`. Replace it with a passing test that configures the controller to trust the BFF's address.
- Test: `controller/tests/test_trusted_proxy.py`.

**Tests:**
- `test_untrusted_peer_xff_is_ignored`: the rate-limit key and audit `client_ip` stay the peer.
- `test_trusted_peer_uses_rightmost_untrusted_hop`, parametrized over a chain, IPv6, a trusted proxy chain, and malformed or empty values.
- `test_default_settings_behave_as_before`.
- `test_login_limiter_keys_on_forwarded_ip_when_trusted`: two browser IPs behind one trusted BFF are limited independently.

**Interfaces:**
- Produces `client_ip(request)`, with an unchanged signature.
- The BFF already overwrites `X-Forwarded-For` with the browser peer (`web_common/controller.py`).

### Task 2 (W): G3 keyset paging and G4 `last_report_at`, one migration

**Files:**
- Create: `controller/src/udcs_controller/core/cursor.py`:
  - `encode_cursor(created_at: datetime, id: uuid.UUID) -> str`
  - `decode_cursor(value: str) -> tuple[datetime, uuid.UUID]`, which raises `ValueError` on any malformed input.
  - `keyset_before(created_col, id_col, cursor) -> ColumnElement[bool]`, implementing `created_at < t OR (created_at = t AND id < :id)`.
- Modify: `jobs/router.py` `GET /jobs` and `audit/router.py` `GET /admin/audit-events`.
  - Add an optional `before: str | None` query parameter.
  - When more rows exist, set the `X-Next-Cursor` header and `Link: <...?before=...>; rel="next"`.
  - Bodies stay `list[...]`.
  - An invalid cursor returns 422 `{"detail": "invalid cursor"}`.
- Modify: `jobs/models.py`. Add `last_report_at: Mapped[datetime | None]`, plus `Index("ix_jobs_owner_created_id", owner_id, created_at, id)`.
- Modify: `audit/models.py`. Add `Index("ix_audit_events_created_id", created_at, id)`.
- Modify: `jobs/schemas.py`. `JobOut.last_report_at: datetime | None`.
- Modify: `jobs/service.py`.
  - `_apply_report` sets `job.last_report_at = now` only when the report is accepted for the current node and attempt.
  - The requeue path clears it.
- Create: `database/migrations/versions/0008_web_paging_last_report.py`, with `down_revision="0007"`, adding the column and both indexes. Write a real `downgrade`.
- Test: `controller/tests/test_paging.py`, `controller/tests/test_last_report.py`.

**Tests:**
- `test_jobs_keyset_pages_without_gaps_or_duplicates_under_equal_timestamps`: frozen clock, 25 jobs, `limit=10`, walk the pages.
- `test_audit_keyset_pages_without_gaps_or_duplicates`.
- `test_invalid_cursor_is_422`, parametrized: not base64, bad JSON, bad uuid, bad time.
- `test_forged_cursor_cannot_reveal_other_users_jobs`.
- `test_last_page_has_no_next_cursor`.
- `test_bare_list_body_unchanged`.
- `test_last_report_at_set_on_assigned_node_report`.
- `test_last_report_at_unchanged_by_fenced_report`.
- `test_last_report_at_cleared_on_requeue`.
- `test_queued_job_has_null_last_report_at`.
- `test_migration_0008_round_trip`, following the existing migration-test pattern.

### Task 3 (W): G2 pending packages

**Files:**
- Modify: `controller/src/udcs_controller/packages/router.py`. Add `GET /admin/packages`:
  - Permission: `ManageJobs`.
  - Query: `state: Literal["pending"]`, `kind: Literal["environment", "dataset"] | None`, `limit` 1..200 (default 50), `before: str | None`.
  - Response: `{items: [{digest, kind, name, version, owner_username, created_at, total_bytes, file_count}], next_cursor}`, ordered `created_at desc, digest desc`. The cursor uses `digest` as the tie-break, so it needs a variant in `core/cursor.py` that accepts a string key.
  - Filter: `approved_at IS NULL AND kind != 'package'`.
- Test: `controller/tests/test_packages_pending.py`.

**Tests:**
- `test_pending_lists_unapproved_environments_and_datasets_only`: approved ones and `kind=package` are excluded.
- `test_pending_requires_manage_jobs`: 403 for students and researchers.
- `test_pending_paging`.
- `test_approving_removes_from_pending`.

### Task 4 (A): G1 aggregate utilization

**Files:**
- Modify: `controller/src/udcs_controller/config.py`. Add `summary_min_nodes: int = Field(default=5, ge=2, le=1000)` (env `UDCS_SUMMARY_MIN_NODES`).
- Modify: `nodes/schemas.py`. Add `PoolUtilization`, with defaults so existing clients are unaffected, as the `ResourceSummary.utilization` field. Shape per spec §7 G1:
  - `{suppressed, k, nodes_reporting, cpu{udcs_percent, total_percent}, memory{udcs_bytes, total_used_bytes}, gpu{suppressed, gpus_reporting, udcs_percent, total_percent}, occupancy{in_use_locally, of_nodes}, jobs_running}`
- Modify: `nodes/service.py` `resource_summary`.

**Aggregation rules (spec §7):**
- **Which nodes count:** online and ACTIVE nodes whose telemetry validates through `_parse_or_none(TelemetrySnapshot, …)` and carries `usage`.
- **CPU:** logical-core-weighted mean, rounded to 10% steps.
- **Memory:** sums, rounded to whole GiB.
- **GPU:** mean over all reported adapters' `utilization_percent`, rounded to 10% steps. Suppressed separately when fewer than k nodes report GPU usage. Adapter IDs never appear.
- **Occupancy:** count of nodes whose `interactive_state == active`, rounded to the nearest 5. The result is 0 only when the true value is 0, and otherwise at least 5. `of_nodes` is rounded to the nearest 5 as well.
- **Jobs running:** the count of jobs in state `running` on counted nodes, rounded to the nearest 5 under the same rule.
- **Suppression:** below k, every value is null.

**Tests** (`controller/tests/test_pool_utilization.py`):
- `test_suppressed_below_k_and_shown_at_k`
- `test_gpu_block_suppressed_independently`
- `test_cpu_weighted_by_cores_and_rounded`
- `test_occupancy_rounded_and_zero_only_when_zero`
- `test_nodes_without_usage_are_excluded_from_nodes_reporting`
- `test_student_response_has_no_identity_or_per_node_values`: walk the JSON and assert no hostname, IP, lab, node id or adapter id.
- `test_existing_summary_fields_unchanged`

**Also:** add a threat-model row in `docs/security/threat-model.md` for presence inference, with its residual risk.

### Task 5 (W): OpenAPI snapshot

**Files:**
- Create: `tools/openapi_snapshot.py`. It writes canonical JSON (`sort_keys=True, indent=2`) of `create_app(Settings(database_url="sqlite://")).openapi()` to `docs/api/openapi.json`. `--check` exits 1 on any difference.
- Create: `controller/tests/test_openapi_snapshot.py`, containing `test_openapi_matches_snapshot`. Its failure message names the regeneration command and says to review the web view-models.
- Modify: `docs/api/README.md`. Document the new endpoints and parameters: `before`, `X-Next-Cursor`, `last_report_at`, `utilization`, `GET /admin/packages`, `UDCS_TRUSTED_PROXIES`.

### Task 6 (orchestrator, plus A for review): verification

- **Security review (A):** a read-only review of the W1 diff. Every finding is fixed before the report.
- **Full suite:** `uv run pytest -q -m "not hardware and not e2e"`, `ruff check`, `ruff format --check`.
- **PostgreSQL:** it is not available locally. The G3 keyset and migration tests run in CI's PostgreSQL job only when the branch is pushed, which needs founder approval. The report states this.
- **W1 report:** `docs/web/reports/w1.md`. W1 has no UI, so it has no interface screenshots; the report says so explicitly.

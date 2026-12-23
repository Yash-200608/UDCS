# W3: Portal Projects Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development. Routing per `CLAUDE.md`: (A) = `architect`, (W) = `worker`. Subagents never commit; the orchestrating session reviews and commits.

**Goal:** A researcher can do the following without the CLI:
- create a project as a `udcs.toml` built from a form, or open an existing project folder;
- validate it with exactly the CLI's rules;
- manage its dependencies (approved environment, pins checked against the lock, datasets);
- register it with the controller;
- submit it, honestly disabled while user code is off;
- download verified outputs of finished package jobs.

**Architecture:**
- **No new storage:** a project is a folder. The portal keeps an uploaded folder in a per-session temporary *workspace* for at most 1 hour.
- **Reuse, no duplication:** all validation and packaging reuses `udcs_client.spec` (`ProjectSpec`, `render_spec`, `write_spec`, `initial_spec`, `load_spec`, `SpecError`), `udcs_client.select` (`select_files`, `scan_secrets`), `udcs_client.check` (`check_offline`, `check_online`, `Report`), `udcs_shared.transfer` (`manifest_from_files`) and `udcs_shared.transfer_http` (`ChunkedUploader`, `download_verified`), plus `udcs_client.results` (`check_outputs`).
- **Downloads:** a download is fully verified against its SHA-256 on the server before any byte reaches the browser.

**Spec:**
- `docs/superpowers/specs/2026-11-29-udcs-web-interfaces-design.md` §5 (projects pages), §6 (folder upload and verified downloads).
- The W3 row of the milestone table, including the **W0 deferred acceptance item**.

## Global constraints

- **User code stays disabled.** The portal never enables it. Submit is shown disabled, with the H9 text from `GET /deployment`, while `user_code_enabled=false`. Registering a package is allowed, as in the CLI.
- **Upload limits:**
  - Raise the request body limit on the upload route only (W0 M1 per-route override) to `policy.max_package_bytes` plus multipart overhead.
  - Stream to disk. Never buffer the whole upload in memory.
  - Enforce `max_files`, `max_file_bytes` and `max_package_bytes` from `GET /packages/policy` *while streaming*, and abort at the first overflow.
  - Allow at most 1 workspace per session and at most `max_concurrent_transfers` uploads at once (semaphore).
  - Check free space on `tmp_dir` before writing.
- **Path safety (W0 deferred item):**
  - Every client-supplied name goes through `udcs_shared.packages.path_problem()`.
  - The final path must also resolve inside `workspace_root` (`Path.resolve()` plus `is_relative_to`).
  - Reject: `..` segments, absolute paths (`/x`, `C:\x`, `\\server\share\x`), backslash separators, empty names, Windows reserved names, and collisions including case-only ones (`a.py` vs `A.py`).
  - Nothing may ever be written outside the workspace; tests assert this by scanning the parent directory.
- **Workspaces:** each is `tmp_dir/<random 128-bit>/`. It is deleted at sign-out, on idle sweep, after 1 h, and on BFF shutdown. A shared token is never written into it.
- **Downloads:**
  - `check_outputs`, then `download_verified` to a temp file, then `FileResponse` with `Content-Disposition: attachment; filename*=UTF-8''<basename>`, `X-Content-Type-Options: nosniff` and `application/octet-stream`.
  - On a hash or size mismatch: an error page, and **0 bytes** of the file sent.
- **Copy:** Concept B restraint. Every failed check is shown with the CLI's own message (sanitised). No new validation rules are invented.

## Review focus

1. **Folder uploads with hostile names:** `../evil.py`, `C:\x`, `\\srv\s\x`, `a/../../b`, NUL, a trailing dot or space, `CON.txt`, and case collisions, sent both as `webkitRelativePath` via JS and as a plain multipart post. Expected: rejected with a clear message, and nothing outside the workspace (Task 2).
2. **An upload that exceeds a cap halfway through:** aborted, the partial files deleted, a clear message shown, and the workspace usable again (Task 2).
3. **A `udcs.toml` with an unknown key, a range pin, or an environment digest that isn't approved:** the CLI's exact messages are shown, per field (Task 1).
4. **Two tabs uploading at once, or a re-upload while a workspace exists:** the old workspace is replaced atomically, with no mixing of files (Task 2).
5. **A download where the controller serves wrong bytes:** 0 bytes reach the browser and an error page is shown (Task 3).

---

### Task 1 (W): Project form, `udcs.toml` preview and download, dependencies view-model

**Files:** create `portal/src/udcs_portal/routes/projects.py`, `portal/src/udcs_portal/viewmodels/projects.py`, templates under `pages/projects*.html`, and `portal-projects.css`.

**Pages:**

| Route | Content |
|---|---|
| `GET /projects` | "Projects you've run": distinct `package` digests from your jobs, resolved via `GET /packages/{digest}` (name and version), with the last run and its state |
| `GET /projects/new` | A form for name, version, entry script, args, resource class (cpu, memory, disk, gpu), environment (approved environments picker), requirements (`name==version` lines), datasets (approved datasets picker with a mount name), include patterns, and `allow_flagged` |
| `POST /projects/new/preview` | Builds a `ProjectSpec`. `SpecError` problems are shown per field, and a valid spec is shown as a live `udcs.toml` preview |
| `POST /projects/new/udcs.toml` | Downloads the rendered file |

On the dependencies panel, the environment's lock comes from `GET /packages/{digest}`. Each requirement is shown as matched or missing against that lock, using the CLI's `environment_problems` / `check_online` wording.

**Tests:** spec errors per field; preview equals `render_spec`; the downloaded bytes reload through `load_spec`; an unapproved environment is refused; the lock diff; CSRF on the POSTs.

### Task 2 (A): Folder upload workspace and validation

**Files:** create `portal/src/udcs_portal/workspace.py` and the routes `GET /projects/open` and `POST /projects/open`, plus `GET /projects/w/{wid}`, `POST /projects/w/{wid}/dependencies`, `POST /projects/w/{wid}/register`, `POST /projects/w/{wid}/submit` and `POST /projects/w/{wid}/discard`. Templates and tests are included.

**Workspace module:**
- `Workspace.create(root, session_id)`
- `Workspace.write_stream(name: str, stream, limits)`, which raises `UploadRefused(reason)`
- `Workspace.files()`
- `Workspace.delete()`
- `sweep_workspaces(root, now)`

**Upload:** the multipart body is parsed with a streaming parser that has explicit limits. Use Starlette's `request.form(max_files=..., max_part_size=...)` if it can stream to disk under the limits; otherwise parse with `python-multipart` directly.

**JavaScript:** `ui.js` sends `FormData` entries named by `file.webkitRelativePath`. A plain no-JS multipart post is also accepted, keeping only the base names the browser sends, and the page says so.

**After upload:**
1. `check_offline(workspace)`, then `check_online(report, api)`, then the report view: files, largest five, flagged secrets, problems.
2. **Dependencies:** edit the environment, requirements and datasets, then rewrite `udcs.toml` in the workspace with `write_spec`.
3. **Register:** `ChunkedUploader` uploads each selected file, then `api.register(manifest)`. The digest the controller returns must equal the local digest.
4. **Submit:** while user code is disabled, the button is disabled with the H9 text and the POST returns the same message. When enabled (tests only, via `set_user_code`), it calls `POST /jobs` with the package digest.

**Tests:**
- Every Review focus 1–4 case, through both the JS-style and the plain multipart forms.
- Mirror the cases in `client/tests/test_client_hostile_project.py`: deny lists, secrets, unsafe names, junction and symlink-like entries.
- The registered digest equals the local one.
- Workspace TTL and sign-out cleanup.
- A test that nothing is written outside the workspace root.

### Task 3 (W): Verified output downloads and results page

**Files:** extend `routes/jobs.py`:
- `GET /jobs/{id}/outputs` lists outputs from `GET /jobs/{id}/outputs` (path, size, short SHA-256).
- `GET /jobs/{id}/outputs/{index}` is the verified download.

The result panel on job detail gains an outputs table for package jobs, with the H4 wording.

**Tests:**
- A `SimulatedNode` that uploads outputs, then a download whose body equals the file.
- A hostile server returning wrong bytes, a wrong size or an unsafe path: 0 bytes reach the browser.
- Another user's job gives 404.
- An index out of range gives 404.

### Task 4 (orchestrator): browser verification, including the deferred W0 item

1. In the built-in browser, perform a **real directory selection** for both the JS upload and the plain upload. The founder picks the folder, or it is staged through a native dialog. Record what Chromium sends for each.
2. Repeat with a folder that contains hostile names, where the filesystem allows them.
3. Screenshots of every new page at 1440 and 375 px.
4. A security audit (`security-auditor`), then fix every finding.
5. Full suite, ruff, push, and CI green.
6. `docs/web/reports/w3.md`, which also closes or re-defers the W0 item explicitly.

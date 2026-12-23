# UDCS Server MSI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** One `udcs-server-<version>-x64.msi` that installs the controller, the portal and the console as three Windows services on one PC. After install, the only manual step is creating the first administrator on a loopback-only setup page.

**Architecture:**
- A new uv workspace member, `server/` (`udcs-server`), holds everything that runs on the server PC:
  - the pywin32 service host;
  - TLS generation;
  - an idempotent `configure` step and a `remove` step, which the MSI runs as deferred SYSTEM custom actions;
  - a small CLI (`renew-tls`).
- The controller gains two setup endpoints that are only reachable over loopback. The console gains a `/setup` page.
- Packaging copies the agent's approach (`tools/package_agent.py`, `tools/build_msi.py`, `installer/windows/UDCSAgent.wxs`) into server-specific files. The agent's files are not edited.

**Tech Stack:**
- Python 3.12, FastAPI, pywin32, cryptography;
- WiX 5 (a local dotnet tool), with the WixToolset.UI and WixToolset.Util extensions 5.0.2;
- PowerShell 5.1 for the acceptance script only.

**Spec:** `docs/superpowers/specs/2026-12-04-udcs-server-msi-design.md` (approved 2026-12-04; read its "Build order", "Design", "Builder-check resolutions" and the agent MSI lessons).

## Global Constraints

- Services `UDCSController`, `UDCSPortal` and `UDCSConsole` run under virtual accounts (`NT SERVICE\<name>`). They start delayed-auto, with recovery restarts at 10 s / 30 s / 60 s. Portal and console depend on the controller.
- Ports: portal **443**, controller **8443**, console **8444**. The properties `PORTAL_PORT`, `CONTROLLER_PORT` and `CONSOLE_PORT` override them.
- Firewall: 443 and 8443 on **all profiles, Public included** (founder, re-confirmed 2026-12-04). 8444 is scoped by `CONSOLE_SCOPE`, default `LocalSubnet`.
- Code goes in `C:\Program Files\UDCS\Server\`; data goes in `C:\ProgramData\UDCS\Server\` (`config\`, `data\`, `tls\`, `logs\`, `tmp\portal\`). The ACLs are as in the spec's table.
- SQLite by default. The `DATABASE_URL` property is `Hidden`, reaches the custom action only through `CustomActionData`, and is never logged.
- The setup code is 128-bit, base32. Only its SHA-256 is stored, in `config\setup-code.sha256`; the plain code goes in `setup-code.txt`. Both files are deleted once the first admin exists.
- The installer-generated CA is valid for 2 years and its key is discarded after signing. It is imported into this machine's Root store only when the installer generated it, and removed at uninstall by the thumbprint recorded at install.
- The controller runs with `UDCS_TRUSTED_PROXIES=127.0.0.1/32,::1/128`.
- Never edit `installer/windows/UDCSAgent.wxs`, `tools/build_msi.py` or `tools/package_agent.py`. The server gets its **own permanent UpgradeCode**.
- MSI lessons:
  - Custom-action commands are passed with `-EncodedCommand`, or as a `python.exe -I -m ...` command with no `[ ]` or `{ }` in it.
  - Custom actions use `WixQuietExec64`.
  - `MajorUpgrade Schedule="afterInstallValidate"`.
  - Run `tools/inspect_msi.ps1`-style checks before any install.
- User-code execution stays disabled. No new CLI commands for user or node management (founder decision). Unsigned MSI.
- No new third-party dependencies beyond `pywin32` and `cryptography` (both already in the workspace lock).

## Review Focus

1. **Reinstall or upgrade over an existing install.** Configure must keep the `.env` values, the database, the TLS files and the CA thumbprint. It must not issue a new setup code once users exist. *Test: `test_configure_rerun_keeps_everything` (Task 4).*
2. **The setup page reached from another PC.** A LAN browser, even one sending `Host: localhost:8444`, gets 404 on `/setup`. Other console routes still refuse a `localhost` Host. *Tests: Task 2.*
3. **A port already in use** (IIS on 443, or the trial controller from a repo clone on 8443). The install fails before services are registered, naming the port, the process and the property to set. *Test: `test_port_in_use_message` (Task 4).*
4. **An emptied users table after setup.** Setup must not reopen without the hash file. *Test: `test_setup_not_pending_without_hash_file` (Task 1).*
5. **A PostgreSQL URL with a password.** It must not appear in the MSI log, in configure's stdout or logs, or in any file except `controller.env`. *Tests: `test_database_url_never_printed` (Task 4) and the inspect check in Task 8.*

---

### Task 1: Controller setup endpoints

**Files:**
- Create: `controller/src/udcs_controller/setup/__init__.py`, `controller/src/udcs_controller/setup/router.py`
- Modify: `controller/src/udcs_controller/config.py` (add `setup_hash_file: str | None = None`, `setup_code_file: str | None = None`, env `UDCS_SETUP_HASH_FILE`/`UDCS_SETUP_CODE_FILE`), `controller/src/udcs_controller/main.py:131-142` (include router)
- Test: `controller/tests/test_setup_first_admin.py`; regenerate `docs/api/openapi.json`

**Interfaces:**
- Produces:
  - `GET /api/v1/setup/status` → `{"pending": bool}`.
  - `POST /api/v1/setup/first-admin`, with body `FirstAdminIn{code: str (≤64), username, display_name (≤200), password (MIN_PASSWORD_LENGTH..256)}` → 201 `{"username": str}`.
  - `setup_pending(db, settings) -> bool`: true when the hash file exists **and** no user rows exist.
- Consumes: `auth.service.create_user(db, *, username, display_name, password, role)`, `audit.service.record_event(db, request, *, now, actor_type, action, ...)`, `app.state.login_limiter.allow(key)`.

**Rules:**
- **Loopback means the TCP peer.** Both routes check `request.client.host` with `udcs_shared.urls.is_loopback_host`, **not** `client_ip()`: the BFF is a trusted proxy, so `client_ip()` returns the browser's address.
- **404 whenever setup isn't open.** A non-loopback peer, or setup not pending, gets 404 `{"detail": "Not Found"}`, identical to an unknown route.
- **Code check.** `hmac.compare_digest(sha256(code.strip().upper().replace("-", "")).hexdigest(), stored)`. A wrong code gets 403 `"setup code is wrong"`, and the attempt goes through the limiter key `setup|<peer>`. Over the limit gets 429.
- **On success:**
  1. Create the user with `Role.ADMIN`.
  2. Record audit `setup.first_admin` (actor_type system, target the user id, no details).
  3. Commit.
  4. Unlink both files. A failed unlink logs a warning only.

- [ ] **Step 1: Write the failing tests**, each pinning one rule:
  - `test_status_pending_when_hash_file_and_no_users`;
  - `test_status_404_for_non_loopback_peer` (a TestClient with `client=("10.0.0.5", 1234)`);
  - `test_status_404_when_users_exist`;
  - `test_setup_not_pending_without_hash_file` (empty users table, no file → `pending` false, POST 404);
  - `test_first_admin_created_audited_and_files_removed`;
  - `test_wrong_code_403_and_rate_limited` (the 6th try in a minute gets 429 with the default `login_attempts_per_minute`; read the setting rather than hard-coding it);
  - `test_second_post_after_success_is_404`;
  - `test_x_forwarded_for_loopback_from_remote_peer_is_still_404`;
  - `test_short_password_422`.
- [ ] **Step 2:** `uv run pytest controller/tests/test_setup_first_admin.py -q`. Expected: FAIL (404 for every route).
- [ ] **Step 3: Implement** the router and settings as above.
- [ ] **Step 4:** Run the tests. Expected: PASS. Then run `uv run python tools/openapi_snapshot.py --write` and `uv run pytest controller/tests -q`. Expected: PASS.
- [ ] **Step 5:** Commit `feat(controller): loopback-only first-admin setup endpoints`.

### Task 2: Console `/setup` page

**Files:**
- Create: `console/src/udcs_console/routes/setup.py`, `console/src/udcs_console/templates/setup.html`
- Modify:
  - `console/src/udcs_console/app.py` (include the router);
  - `web_common/src/udcs_web_common/security.py` `host_allowed`, and `web_common/src/udcs_web_common/csrf.py` `expected_origin`: allow `localhost:<port>` / `127.0.0.1:<port>` / `[::1]:<port>` **only** when the route path is `/setup`, the TCP peer is loopback, and the app setting `setup_route_enabled` is true (console only; default false);
  - `web_common/src/udcs_web_common/settings.py` (add that setting).
- Test: `console/tests/test_setup_page.py`, plus a case in `web_common/tests/test_security_headers.py` or the existing host-check test file.

**Interfaces:**
- Consumes: `GET /api/v1/setup/status` and `POST /api/v1/setup/first-admin` (Task 1), called **without** a session token through the shared controller client.
- Produces:
  - `GET /setup`: the form, with fields `code`, `username`, `display_name`, `password`, `password2` and the CSRF token. Sign-in isn't required.
  - `POST /setup`: on success, a 303 redirect to `/signin?notice=admin-created`. The sign-in page shows "Administrator created. Sign in." for that notice value only.

**Rules:**
- Both handlers return 404 unless the TCP peer is loopback **and** status says pending.
- Mismatched passwords show "The passwords don't match" inline. Controller 403 shows "That setup code is wrong"; 429 shows "Too many tries. Wait a minute."
- Concept D styling, with the existing console macros and form card.

- [ ] **Step 1: Write the failing tests:**
  - `test_setup_404_for_lan_peer_even_with_localhost_host`;
  - `test_setup_404_when_not_pending`;
  - `test_setup_form_renders_for_loopback_when_pending`;
  - `test_setup_post_requires_csrf`;
  - `test_setup_success_redirects_to_signin_notice`;
  - `test_password_mismatch_inline`;
  - `test_other_routes_refuse_localhost_host_when_public_origin_set`;
  - `test_setup_page_passes_csp_lint`.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** `uv run pytest console/tests web_common/tests -q`. Expected: PASS.
- [ ] **Step 5:** Commit `feat(console): first-run /setup page (loopback only)`.

### Task 3: `udcs-server` package, TLS and env files

**Files:**
- Create:
  - `server/pyproject.toml` (name `udcs-server`; depends on `udcs-controller`, `udcs-portal`, `udcs-console`, `cryptography`, and `pywin32; sys_platform=='win32'`; script `udcs-server = udcs_server.cli:main`);
  - `server/src/udcs_server/__init__.py`;
  - `server/src/udcs_server/paths.py`;
  - `server/src/udcs_server/tls.py`;
  - `server/src/udcs_server/envfile.py`.
- Modify: the root `pyproject.toml` (add `server` to the workspace members and `[tool.uv.sources]`; add `server/tests` to `testpaths`), `.github/workflows/ci.yml` if testpaths aren't picked up automatically.
- Test: `server/tests/test_tls.py`, `server/tests/test_envfile.py`.

**Interfaces:**
- Produces:
  - `paths.Layout(program: Path, data: Path)`, with properties `config`, `data_dir`, `blobs`, `tls`, `logs`, `tmp_portal`, `setup_code`, `setup_hash` and `ca_thumbprint_file`. `Layout.default()` uses `%ProgramFiles%\UDCS\Server` and `%ProgramData%\UDCS\Server`.
  - `tls.generate(out_dir: Path, *, server_name: str, now: datetime, days: int = 730) -> TlsResult(ca_pem: Path, cert: Path, key: Path, ca_thumbprint_sha1: str)`. It uses ECDSA P-256, as `tools/make_trial_tls.py` does (port the code; don't import the tool). The SANs are `server_name`, the host name, the FQDN, local IPv4 addresses, `localhost`, `127.0.0.1` and `::1`. The CA key never touches disk.
  - `envfile.read(path) -> dict[str, str]`.
  - `envfile.merge_write(path, desired: dict[str, str], *, keep_existing: bool) -> None`. It writes atomically and refuses newline characters in values. On upgrade, existing keys win.

- [ ] **Step 1: Write the failing tests:**
  - `test_cert_sans_include_server_name_and_loopback`;
  - `test_cert_valid_730_days_and_chains_to_ca`;
  - `test_ca_key_not_written` (only `ca.pem`, `server.pem` and `server.key` exist);
  - `test_envfile_roundtrip`;
  - `test_merge_keeps_existing_on_upgrade`;
  - `test_newline_in_value_refused`.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run `uv sync --all-packages`, then `uv run pytest server/tests -q`. Expected: PASS.
- [ ] **Step 5:** Commit `feat(server): udcs-server package with TLS and env-file helpers`.

### Task 4: `configure` and `remove`

**Files:**
- Create:
  - `server/src/udcs_server/winops.py`: a thin `WinOps` protocol with one method per OS action. Its real implementation calls `icacls`, `sc.exe`, `netsh advfirewall` (or `New-NetFirewallRule` through `-EncodedCommand`), `certutil -addstore Root` / `-delstore Root <thumbprint>`, and `Get-NetTCPConnection` for the port owner. Each command is built by a pure function.
  - `server/src/udcs_server/configure.py`.
  - `server/src/udcs_server/remove.py`.
- Test: `server/tests/test_configure.py`, `server/tests/test_winops_commands.py`.

**Interfaces:**
- Consumes: `Layout`, `tls.generate`, `envfile.merge_write`, `udcs_controller.database` migration (`upgrade_to_head` or whatever `udcs-controller migrate` calls; reuse that function).
- Produces:
  - `configure.Options(server_name, database_url, cert_file, key_file, console_scope, portal_port=443, controller_port=8443, console_port=8444)`.
  - `configure.run(opts, layout, ops: WinOps, *, now) -> None`.
  - `python -I -m udcs_server.configure`, which reads its options from the environment variable `UDCS_SERVER_CONFIGURE` (JSON, set from CustomActionData by the MSI) so that no secret is on a command line.
  - `remove.run(layout, ops, *, remove_data: bool)`.
  - `python -I -m udcs_server.remove [--remove-data]`.

**Order inside `configure.run`** (the spec's numbered steps):
1. Port pre-check: 443, 8443, 8444 or their overrides. An owner that is one of our own services counts as free on upgrade.
2. Folders and ACLs.
3. TLS: the given cert and key, or `tls.generate` when none exist. Never overwrite. Record the CA thumbprint, then import the CA.
4. The three `.env` files.
5. Migrate.
6. Setup code: only if no users exist and no hash file exists yet. If users exist, delete any leftover code and hash files.
7. Register or update the services.
8. Firewall rules.
9. Start the services.

**Error message (exact):** `Port {port} is in use by {process}; set {PROPERTY} to another port.` It exits with code 2.

- [ ] **Step 1: Write the failing tests** with a recording fake `WinOps`:
  - `test_fresh_configure_order_of_operations`;
  - `test_configure_rerun_keeps_everything`;
  - `test_port_in_use_message`;
  - `test_supplied_cert_not_imported_to_root`;
  - `test_setup_code_written_only_when_no_users`;
  - `test_leftover_setup_files_removed_when_users_exist`;
  - `test_database_url_never_printed` (capture stdout, stderr and logs, and assert the password substring is absent);
  - `test_firewall_profiles_and_console_scope`;
  - `test_remove_keeps_data_without_flag`;
  - `test_remove_deletes_ca_by_recorded_thumbprint`.

  In `test_winops_commands.py`, assert the exact argv lists the command builders return. No `[`, `]`, `{` or `}` may appear in anything the MSI will format.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** `uv run pytest server/tests -q`. Expected: PASS.
- [ ] **Step 5:** Commit `feat(server): idempotent configure and remove steps`.

### Task 5: Service host and `udcs-server` CLI

**Files:**
- Create: `server/src/udcs_server/service.py`, `server/src/udcs_server/cli.py`
- Test: `server/tests/test_service.py`, `server/tests/test_cli.py`

**Interfaces:**
- Produces:
  - `SERVICES: dict[str, ServiceSpec]`, mapping `UDCSController`, `UDCSPortal` and `UDCSConsole` to `(env_file, app_runner)`.
  - `load_env(path) -> None` (sets `os.environ` from the file, without echoing values).
  - One `ServiceFramework` subclass per service, modelled on `node_agent/src/udcs_agent/service.py`:
    - it logs to `logs\<service>.log` through `udcs_shared.logs.configure_logging`;
    - on stop it calls `server.should_exit = True` on the uvicorn server it runs;
    - an exit other than OK calls `os._exit(code)` so SCM recovery applies.
  - Each runner calls the app's existing serve path with the same TLS and proxy rules: controller `proxy_headers=False`, `workers=1`, cert and key from `tls\`.
  - `run_service.py <ServiceName>` entry: a stub written by packaging (Task 6).
  - `udcs-server renew-tls`: regenerates the CA and certificate, swaps the Root entry, restarts the services, and prints `Lab PCs need the new ca.pem: <path>`.

- [ ] **Step 1: Write the failing tests:**
  - `test_services_map_to_env_and_ports`;
  - `test_load_env_sets_environment`;
  - `test_controller_runner_uses_tls_and_no_proxy_headers` (patch `uvicorn.Server` and assert its config);
  - `test_renew_tls_replaces_root_entry_and_restarts` (fake `WinOps`).
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run them. Expected: PASS. Also run a manual smoke test with `python -m udcs_server.service debug UDCSController` against a temporary data dir, and record the result in the report.
- [ ] **Step 5:** Commit `feat(server): Windows service host and renew-tls`.

### Task 6: Payload packaging

**Files:**
- Create: `tools/package_server.py`
- Test: `server/tests/test_package_server.py`

**Interfaces:**
- Produces: `uv run python tools/package_server.py STAGING_DIR`. The layout is:
  - `python\`: a private CPython, copied the way `package_agent.py` does it (reuse its approach and skip list; copy the code, don't import it);
  - `site\`: the runtime closure of `udcs-server`;
  - `run_service.py`;
  - `run_admin.py`;
  - `udcs-admin.ps1`: the admin shell. It loads `controller.env` into the session without printing it and shows a README with the `create-enrollment-key --auto-approve` example and a PowerShell example for creating a user through the API.
  - `README-admin.txt`.
- Consumes: `importlib.metadata` closure, as `package_agent.runtime_closure` uses it.

- [ ] **Step 1: Write the failing test** `test_runtime_closure_contains_web_apps_not_dev_tools`. The closure must include `udcs-portal`, `udcs-console`, `udcs-controller`, `jinja2` and `pywin32`, and must exclude `pytest` and `ruff`.
- [ ] **Step 2:** Run it. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run it. Expected: PASS. Then run `uv run python tools/package_server.py build/server-stage` and `build/server-stage/python/python.exe -I build/server-stage/run_admin.py --version`. Expected: it prints the version.
- [ ] **Step 5:** Commit `build(server): self-contained server payload`.

### Task 7: WiX source and build script

**Files:**
- Create:
  - `installer/windows/UDCSServer.wxs`, with a **new GUID UpgradeCode** generated once with `[guid]::NewGuid()` and commented as permanent;
  - `tools/build_server_msi.py`;
  - `tools/inspect_server_msi.ps1`.
- Test: `server/tests/test_build_server_msi.py` (pure parts: version check, encoded commands, WXS lint).

**Interfaces:**
- Produces: `uv run python tools/build_server_msi.py [--version X] [--out dist]` → `dist/udcs-server-<version>-x64.msi`, with its SHA-256 printed.

**WXS contents (mirroring `UDCSAgent.wxs`):**
- Launch conditions `VersionNT64` and `Privileged`.
- Properties: `SERVER_NAME` (defaulting to the FQDN through a small immediate custom action, or left empty so configure falls back to the FQDN; prefer the latter, because it needs no custom action), `DATABASE_URL` (`Hidden`, `Secure`), `CERT_FILE`, `KEY_FILE`, `CONSOLE_SCOPE`, `PORTAL_PORT`, `CONTROLLER_PORT`, `CONSOLE_PORT`, `REMOVEDATA`.
- Deferred custom actions, all `Impersonate="no"` and `WixQuietExec64`:
  - `StopServer` (EncodedCommand);
  - `ConfigureServer` (`HideTarget="yes"`; its command line sets nothing secret, and the options go through CustomActionData into a SetProperty that builds a `-EncodedCommand` PowerShell wrapper which sets `UDCS_SERVER_CONFIGURE` and runs `python.exe -I -m udcs_server.configure`);
  - `RemoveServer` / `RemoveServerData`.
- UI: Welcome → a server dialog (server name, and an optional PostgreSQL URL with `Password="yes"`) → VerifyReady → Progress → an exit dialog with the setup-code text from the spec and a checkbox, checked by default, that opens `https://localhost:<console port>/setup`.
- Start-menu shortcuts: UDCS Portal, UDCS Console, UDCS admin shell, UDCS server folder.

**Pure tests:**
- `test_wxs_has_new_upgrade_code_not_agent`;
- `test_wxs_major_upgrade_after_install_validate`;
- `test_no_brackets_in_custom_action_values_except_property_refs`;
- `test_database_url_hidden`.

- [ ] **Step 1: Write the failing tests.**
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3: Implement the WXS and the build and inspect scripts.**
- [ ] **Step 4:** Run the tests. Expected: PASS. Then run `uv run python tools/build_server_msi.py`. Expected: the MSI is built and its SHA-256 printed. Then run `powershell -File tools/inspect_server_msi.ps1 dist/udcs-server-*.msi`. Expected: every custom-action command decodes and parses, and `DATABASE_URL` doesn't appear in any logged value.
- [ ] **Step 5:** Commit `feat(installer): UDCS Server MSI (WiX 5)`.

### Task 8: Docs, threat model and review

**Files:**
- Create: `docs/deployment/windows-server.md` (install, silent properties, certificate trust options, setup page, upgrade, uninstall, `renew-tls`, the "stop the trial controller on 8443 first" note, and that `SERVER_NAME` must be the DNS name the lab PCs use).
- Modify:
  - `docs/security/threat-model.md`: rows for setup-code brute force, loopback-only setup, the private CA in the Root store, the Public-profile firewall (risk accepted), and the console scoped to LocalSubnet;
  - `DEVELOPMENT_STATUS.md`.

- [ ] **Step 1:** Write the docs.
- [ ] **Step 2:** Run the full suite: `uv run pytest -q -m "not hardware and not e2e"`, `uv run ruff check .` and `uv run ruff format --check .`. Expected: all pass.
- [ ] **Step 3:** Get an independent `security-auditor` review of Tasks 1–7. Fix every confirmed finding with a test.
- [ ] **Step 4:** Commit `docs(server): deployment guide and threat-model rows`.

### Task 9: Install test on this PC (founder approval required first)

**Files:**
- Create: `tools/acceptance/server_msi_install_check.ps1`, modelled on `msi_install_check.ps1`. It records JSON evidence under `docs/acceptance/data/machines/<id>/`.

The check covers:
1. Install.
2. The three services running.
3. `https://localhost/` (portal) returns 200.
4. The console's `/setup` creates the admin, and the code files are gone afterwards.
5. Sign-in to the console.
6. The agent MSI enrolls against `https://<SERVER_NAME>:8443` with `ca.pem` and an auto-approve key.
7. An upgrade reinstall keeps the data.
8. Uninstall without `REMOVEDATA` keeps `ProgramData`.
9. Uninstall with `REMOVEDATA=1` removes it, and the CA leaves the Root store.

Native dialogs are driven with `agent-desktop` (accessibility tree), not screenshots.

- [ ] **Step 1:** Ask the founder for approval. The test changes services, the firewall and the trust store, and needs the trial controller on 8443 stopped.
- [ ] **Step 2:** Run the check.
- [ ] **Step 3:** Write the milestone report with the evidence, its limits and the unmet criteria.
- [ ] **Step 4:** Commit the evidence.

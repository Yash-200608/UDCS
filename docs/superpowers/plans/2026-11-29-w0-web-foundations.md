# W0: Web Foundations Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Routing per `CLAUDE.md` / `.claude/agents/`: **worker** for tasks marked (W), **architect** for (A), **scout** for lookups. Subagents never commit; the orchestrating session reviews each diff and commits.

**Goal:** Lay the foundation both web apps stand on. A user can sign in and out of the portal and the console against the real controller, through a hardened BFF session. Existing suites stay green.

**Architecture:** Three new uv workspace members.
- `web_common`: the session store, CSRF, security headers, controller client, errors, app factory, serve, templates and static assets.
- `portal` and `console`: thin apps on top of `web_common`.

The BFF keeps the controller's `udcs_s_` token server-side and gives the browser only a `__Host-` cookie. It reuses `udcs_client.api.Api`.

**Tech Stack:** Python ≥3.11, FastAPI, Starlette, Jinja2, python-multipart, httpx, pydantic-settings, pytest, ruff, and vendored htmx 2.0.x.

**Spec:** `docs/superpowers/specs/2026-11-29-udcs-web-interfaces-design.md`, §1, §4, §6, §8 and §9 (W0 row).

## Global Constraints

- **Dependencies:** only `jinja2` and `python-multipart` are added as runtime dependencies. No Node, no CDN at runtime, and no inline `style=`, inline `<script>` or `on*=` attributes in any template.
- **CSP:** `default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'`.
- **Cookies:** `__Host-udcs_portal` / `__Host-udcs_console`, set `Secure; HttpOnly; SameSite=Strict; Path=/`. The session id is `secrets.token_urlsafe(32)` and is rotated at login.
- **Idle timeout:** default 30 min. Cookie lifetime is at most the controller's `expires_at`. Idle expiry and sign-out call `POST /auth/logout`.
- **Binding:** apps bind `127.0.0.1` by default. A non-loopback bind without TLS is refused, and `workers` is always 1.
- **Settings:** env prefixes are `UDCS_PORTAL_` and `UDCS_CONSOLE_`.
- **Never alter existing tests.** `client/tests` and every other existing suite must pass unchanged.
- **htmx config:** `allowEval:false, allowScriptTags:false, includeIndicatorStyles:false, historyCacheSize:0, selfRequestsOnly:true`.
- **Tokens:** `--action-fill:#2563EB` for buttons, `--action-text:#5B9BF8` for links, `--border-strong:#5B6F95` for control boundaries, and `--work:#22D3EE` reserved for live work only.

## Review Focus

1. **Controller unreachable at sign-in, or a TLS failure:** the user sees "Can't reach UDCS right now" plus a request reference. They should not see a 500 or a traceback (Task 5).
2. **Double-submit or replay of the sign-in form with a stale CSRF token:** expect a 403 page with a fresh form, and no session created (Task 5).
3. **Controller session revoked elsewhere** (an admin deactivates the user): the next request gets 401 from the controller. The BFF session is dropped and the user goes to `/signin`, with a relative `next=` only (Task 5).
4. **A token that looks like `udcs_s_` appearing in a rendered page, a response header or a log record:** never allowed. A scan test runs over every response and captured log record (Task 5, Task 7).
5. **A non-admin signs in to the console:** the user sees the refusal page. The controller session is logged out, and no console session survives (Task 7).

---

### Task 1 (W): Workspace members and scaffolding

**Files:**
- Create: `web_common/pyproject.toml`, `web_common/src/udcs_web_common/__init__.py`, `portal/pyproject.toml`, `portal/src/udcs_portal/__init__.py`, `console/pyproject.toml`, `console/src/udcs_console/__init__.py`, `web_common/tests/test_packaging.py`
- Modify: root `pyproject.toml`: add the members, `[tool.uv.sources]`, root `dependencies`, `testpaths` (+`web_common/tests`, `portal/tests`, `console/tests`) and ruff `known-first-party` (+`udcs_web_common`, `udcs_portal`, `udcs_console`). Also `uv.lock`.

**Interfaces:**
- Produces:

  | Package | Depends on | Script |
  |---|---|---|
  | `udcs-web-common` | `udcs-client`, `udcs-shared[http]`, `fastapi`, `uvicorn`, `pydantic-settings`, `jinja2>=3.1,<4`, `python-multipart>=0.0.20,<1` (match the version floors the controller already uses for its shared deps) | — |
  | `udcs-portal` | `udcs-web-common` | `udcs-portal = "udcs_portal.cli:main"` |
  | `udcs-console` | `udcs-web-common` | `udcs-console = "udcs_console.cli:main"` |

  Build backend `uv_build`, as in `client/pyproject.toml`.

- [ ] **Step 1:** Write `test_packages_import_and_dependencies_are_limited`. It imports all three packages, then reads `web_common/pyproject.toml` and asserts that its third-party dependency names are a subset of `{fastapi, uvicorn, pydantic-settings, jinja2, python-multipart, udcs-client, udcs-shared}`.
- [ ] **Step 2:** Create the packages and edit the root `pyproject.toml`. Run `uv lock` and then `uv sync`.
- [ ] **Step 3:** Run `uv run pytest web_common/tests -q`. Expected: PASS. Then run `uv run pytest -q -m "not hardware and not e2e"`. Expected: the same pass count as the baseline recorded before this task.
- [ ] **Step 4:** Commit (orchestrator).

### Task 2 (W): Move the loopback check to `udcs_shared`

**Files:**
- Modify: `shared/src/udcs_shared/urls.py`, adding `is_loopback_host(host: str) -> bool`.
- Modify: `controller/src/udcs_controller/cli.py`. Delete `_is_loopback` and call `is_loopback_host`.
- Test: `shared/tests/test_urls.py` (extend the existing file if there is one, otherwise create it).

- [ ] **Step 1:** Write `test_is_loopback_host`. Assert true for `"localhost"`, `"127.0.0.1"`, `"127.5.5.5"` and `"::1"`; false for `"0.0.0.0"`, `"10.0.0.1"`, `"example.com"` and `""`.
- [ ] **Step 2:** Run the test and confirm it fails with an ImportError.
- [ ] **Step 3:** Implement it with the same logic as the controller's `_is_loopback`. Update the controller call site.
- [ ] **Step 4:** Run `uv run pytest shared/tests controller/tests -q`. Expected: all pass.

### Task 3 (W): Backward-compatible `udcs_client` additions

**Files:**
- Modify: `client/src/udcs_client/output.py`. `ClientError.__init__(message, code=Exit.SERVER, *, transient=False, status: int | None = None)`.
- Modify: `client/src/udcs_client/api.py`. `Api.__init__(http, *, token=None, send_token: bool = False, relogin_hint: str = "run `udcs login`")`. `_call` sets `status` on every `ClientError` that comes from an HTTP response. When `send_token` is true and a token is set, `_call` adds `Authorization: Bearer <token>` to that request only. The 401 message becomes `f"not logged in, or the session expired: {self.relogin_hint}"`.
- Test: `client/tests/test_client_api_web.py` (new file).

The default 401 text must stay byte-identical.

- [ ] **Step 1:** Write the failing tests. Each builds an `httpx.Client(transport=httpx.MockTransport(...), base_url="https://c/api/v1")`.
  - `test_status_is_carried_on_client_errors`: 404, 409, 422, 429 and 503 each raise `ClientError` with `.status` equal to the response code.
  - `test_send_token_adds_bearer_per_request_only`: two `Api` objects share one client with tokens `udcs_s_a` and `udcs_s_b`. Each request carries its own token, and `http.headers` never contains `Authorization`.
  - `test_default_api_sends_no_token_and_keeps_cli_wording`: no header is sent, and the 401 message ends with "run `udcs login`".
  - `test_relogin_hint_is_used`: `relogin_hint="sign in again"` appears in the 401 message.
- [ ] **Step 2:** Run `uv run pytest client/tests/test_client_api_web.py -q` and confirm it fails.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `uv run pytest client/tests -q`. Expected: the new tests pass, and every pre-existing client test passes **unmodified**.

### Task 4 (W): Design tokens, vendored assets and asset hashing

**Files:**
- Create in `web_common/src/udcs_web_common/static/`:
  - `tokens.css` with the spec §4 values, the type ramp, spacing, radius, motion and the reduced-motion rule.
  - `base.css`: layout primitives, focus ring, buttons, pills and the utility classes for fixed widths.
  - `fonts/`: Inter 400/500, Space Grotesk 500 and JetBrains Mono 400, as Latin woff2.
  - `icons.svg`: a sprite of about 40 Tabler outline icons, with ids `i-<name>`.
  - `vendor/htmx.min.js` (2.0.11).
  - `vendor/VENDORED.md`: source URL, version, npm tarball sha512 checked against registry integrity, file SHA-384, licence, and the list of icons included.
- Create: `web_common/src/udcs_web_common/assets.py`. `AssetMap.build(static_dir: Path) -> AssetMap`, with `.url(name: str) -> str` returning `/static/<stem>.<sha256[:8]><suffix>`, and `.resolve(hashed: str) -> Path | None`.
- Test: `web_common/tests/test_tokens.py`, `web_common/tests/test_assets.py`.
- Tool: `tools/web/vendor_assets.py`. It downloads into a fresh temp dir, verifies the npm tarball integrity, extracts only the needed files and writes `VENDORED.md`. It is re-runnable. Downloads need the founder's approval first.

- [ ] **Step 1:** Write the tests.
  - `test_declared_text_pairs_meet_wcag_aa`. It parses `tokens.css` custom properties and computes the WCAG contrast ratio:
    - ≥ 4.5 for text-1/2/3 on canvas, surface-1 and surface-2;
    - ≥ 4.5 for `#FFFFFF` on action-fill;
    - ≥ 4.5 for action-text on surface-2;
    - ≥ 3.0 for border-strong on surface-1.
  - `test_asset_urls_are_content_hashed_and_resolve`.
  - `test_vendored_files_match_recorded_hashes`. It recomputes SHA-384 for each file listed in `VENDORED.md`.
- [ ] **Step 2:** Run the tests and confirm they fail.
- [ ] **Step 3:** Write `tokens.css`, `base.css` and `assets.py`, then run `tools/web/vendor_assets.py`. If a pair fails contrast, adjust that token and record the change in the task report. Never weaken the threshold.
- [ ] **Step 4:** Run `uv run pytest web_common/tests -q`. Expected: PASS.

### Task 5 (A): BFF core: settings, sessions, CSRF, security headers, controller client, errors, app factory

**Files:**
- Create in `web_common/src/udcs_web_common/`: `settings.py`, `sessions.py`, `csrf.py`, `security.py`, `controller.py`, `errors.py`, `logging.py`, `app.py`, `serve.py`.
- Test: `web_common/tests/conftest.py`, `test_sessions.py`, `test_security.py`, `test_serve.py`.

**Interfaces:**
- **Consumes:** `Api(http, token=, send_token=True, relogin_hint="sign in again")` and `ClientError.status` (Task 3); `is_loopback_host` (Task 2); `AssetMap` (Task 4).
- **`WebSettings(BaseSettings)`**: `controller_url: str`, `ca_bundle: Path | None`, `public_origin: str | None`, `host="127.0.0.1"`, `port: int`, `ssl_certfile`, `ssl_keyfile`, `idle_minutes=30` (5..480), `max_sessions=2000`, `tmp_dir: Path`, `max_concurrent_transfers=4`, `log_json=True`, `cookie_name: str`. The portal and console subclass it with their own env prefix and default port: portal 8601, console 8602.
- **`SessionStore`**:
  - `create(token, user: dict, expires_at: datetime, now) -> Session`
  - `get(sid, now, *, touch: bool) -> Session | None`
  - `drop(sid) -> Session | None`
  - `expired(now) -> list[Session]`
  - `Session` fields: `sid`, `token`, `user`, `expires_at`, `last_active`, `csrf`.
  - When `max_sessions` is reached, the oldest-idle session is evicted and logged out.
- **`create_web_app(settings, *, name: str, routers: list[APIRouter], template_dirs: list[Path], http_factory: Callable[[WebSettings], httpx.Client] | None = None, clock=None) -> FastAPI`**.
  - `app.state` holds: `settings`, `store`, `http` (shared client: `base_url=controller_url+"/api/v1"`, CA-pinned, `follow_redirects=False`), `templates`, `assets` and `clock`.
  - Middleware order: request-id → security headers → session load → CSRF → error mapping.
- **Dependencies:**
  - `api_for(request) -> Api` raises a redirect to `/signin` when there is no session.
  - `current_session(request) -> Session`.
- **`signin(request, username, password) -> Response`** and **`signout(request) -> Response`** are shared helpers for both apps:
  - sign-in calls `Api.login`, rotates the sid and sets the cookie;
  - sign-out calls `Api.logout` and clears the cookie.
- **Error mapping:**
  - `ClientError.status == 401` → drop the session and redirect to `/signin?next=<path>`. `next` must start with `/`, must not start with `//`, and must contain no `\`.
  - 403 → `error.html` "You don't have access to this".
  - 404 → "Not found".
  - `transient` → "Can't reach UDCS right now".
  - Every error page shows `Reference: <request id>`.
- **CSRF:** every non-GET/HEAD request needs a form field `csrf` or the header `X-CSRF-Token` equal to `session.csrf`. The sign-in form uses a pre-session token kept in a separate short-lived `__Host-udcs_<app>_pre` cookie. `Origin` must equal `public_origin` (or the request's own origin on loopback), and `Sec-Fetch-Site` must be `same-origin` or `none`. On failure: 403 with no side effect.
- **Security headers** on every response, including errors: the CSP from Global Constraints, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Cache-Control: no-store` (except on hashed `/static/`, which gets `public, max-age=31536000, immutable`), and HSTS when serving TLS.
- **Idle sweeper:** a background task runs every 60 s. It removes expired sessions and calls `POST /auth/logout` for each one, best effort. Shutdown logs out every session.
- **Logging:** a redaction filter replaces `udcs_s_[A-Za-z0-9_-]+` and `udcs_e_[A-Za-z0-9_-]+` with `[redacted]`, and never logs headers or bodies.
- **`serve(argv, *, prog, settings_cls, app_factory) -> int`** takes `--host`, `--port`, `--ssl-certfile` and `--ssl-keyfile`. A non-loopback host without both TLS files exits 2 with a message. It runs uvicorn with `workers=1`, `server_header=False` and `proxy_headers=False`.

**Test harness** (`web_common/tests/conftest.py`): reuse the controller test pattern. A real `create_app(Settings(sqlite tmp))` runs in process. `http_factory` returns `TestClient(controller_app, base_url="https://testserver/api/v1")`. A tiny test app built with `create_web_app` adds a router with GET `/` (needs a session) and POST `/echo` (needs CSRF). The browser is a `TestClient(web_app, base_url="https://portal.test")` with `public_origin="https://portal.test"`.

- [ ] **Step 1:** Write the failing tests.

  **Sessions and cookies:**
  - `test_signin_sets_host_prefixed_cookie_with_flags`
  - `test_sid_rotates_on_signin`. A sid planted before sign-in is not reused.
  - `test_token_never_reaches_browser_or_logs`. Scan every response body and header, plus records captured by `caplog`, for `udcs_s_`.
  - `test_idle_timeout_logs_out_at_controller`. Advance the clock 31 min and run the sweep. The controller's `/auth/me` with that token now returns 401.
  - `test_cookie_lifetime_not_beyond_controller_expiry`.
  - `test_signout_revokes_controller_session`.
  - `test_controller_401_drops_session_and_redirects_with_safe_next`. Parametrize `next` with `//evil.test`, `/\\evil`, `https://evil.test` and `/jobs`. Only `/jobs` survives.

  **CSRF and origin:**
  - `test_post_without_csrf_is_403_and_has_no_effect`
  - `test_post_with_foreign_origin_is_403`
  - `test_post_with_cross_site_fetch_metadata_is_403`
  - `test_stale_signin_token_is_rejected_without_creating_session`

  **Headers and error pages:**
  - `test_security_headers_on_200_404_and_500`
  - `test_static_assets_are_immutable_and_pages_are_no_store`
  - `test_controller_unreachable_shows_friendly_page_with_reference`. The `http_factory` transport raises `httpx.ConnectError`.

  **Serve:**
  - `test_serve_refuses_public_host_without_tls`. `serve(["--host", "0.0.0.0"])` returns 2 and does not start uvicorn (monkeypatch `uvicorn.run`).
- [ ] **Step 2:** Run `uv run pytest web_common/tests -q` and confirm the tests fail.
- [ ] **Step 3:** Implement the modules to the interfaces above.
- [ ] **Step 4:** Run `uv run pytest web_common/tests -q`. Expected: all pass.

### Task 6 (W): Base templates, macros, `ui.js`, CSP lint

**Files:**
- Create in `web_common/src/udcs_web_common/templates/`:
  - `base.html`: `<meta name="htmx-config">` with the Global Constraints config; links to `tokens.css`, `base.css` and htmx via `assets.url`; `hx-headers` on `<body>` carrying the CSRF token as JSON in an attribute; `#toasts` `aria-live="polite"`; a skip link.
  - `macros/{pill,field,states,icon}.html`
  - `error.html`
- Create: `static/ui.js` (under 200 lines; W0 needs only dialog focus and copy-to-clipboard).
- Test: `web_common/tests/test_csp_lint.py`.

- [ ] **Step 1:** Write the failing tests.
  - `test_rendered_pages_have_no_inline_style_script_or_handlers`. Render every template in `web_common`, `portal` and `console` with a stub context, then parse with `html.parser`. Fail on any `style` attribute, any `<script>` without `src`, any attribute starting with `on`, and any `hx-on*` attribute.
  - `test_htmx_config_is_locked_down`. Parse the meta JSON and assert the five values.
- [ ] **Step 2:** Run the tests and confirm they fail.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run the tests. Expected: PASS.

### Task 7 (W): Portal and console sign-in, sign-out and signed-in shells

**Files:**
- Create in `portal/src/udcs_portal/`:
  - `settings.py`: `PortalSettings(WebSettings)`, env prefix `UDCS_PORTAL_`, `cookie_name="__Host-udcs_portal"`.
  - `app.py`: `create_portal_app(settings, *, http_factory=None, clock=None)`.
  - `cli.py`: `main(argv=None) -> int`.
  - `routes/auth.py`
  - `templates/{signin.html,shell.html,home_placeholder.html}`
- Create the same set in `console/src/udcs_console/`, with `cookie_name="__Host-udcs_console"`, plus a `templates/refused.html`.
- Test: `portal/tests/conftest.py`, `portal/tests/test_auth_flow.py`, `console/tests/conftest.py`, `console/tests/test_auth_flow.py`.

Copy is fixed:
- Sign-in heading: "Sign in to UDCS".
- 401: "Username or password is wrong."
- 429: "Too many attempts. Wait a minute and try again."
- Console refusal: "This console is for UDCS administrators."

The visual shells follow spec §4:
- The portal top-nav carries the UDCS wordmark and nav items Home, Projects, Jobs, Results and Data. Only Home is live in W0; the rest are rendered as "Coming in W2/W3", not as links.
- The console has a 56 px icon rail.

**Interfaces:**
- **Consumes:** `create_web_app`, `signin`, `signout`, `current_session` (Task 5); templates and macros (Task 6).

- [ ] **Step 1:** Write the failing tests.

  **Portal:**
  - `test_portal_signin_signout_round_trip`
  - `test_portal_wrong_password_message`
  - `test_portal_rate_limited_message`. Loop `login_attempts_per_minute` times.
  - `test_portal_shell_shows_display_name_not_token`

  **Console:**
  - `test_console_refuses_student_and_logs_out_controller_session`. Afterwards, `/auth/me` with that token returns 401.
  - `test_console_admin_signs_in`
  - `test_console_and_portal_cookies_are_distinct`
- [ ] **Step 2:** Run the tests and confirm they fail.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `uv run pytest web_common/tests portal/tests console/tests client/tests -q`. Expected: all pass.

### Task 8 (orchestrator, plus A for review): Spikes, security review, full verification, report

- [ ] **Spike 1: folder-upload relative paths.**
  1. Build a throwaway page `tools/web/spikes/upload_spike.html` served by a throwaway route that is **not** committed to the app.
  2. In the built-in browser (Chromium), upload a nested folder and record whether `webkitRelativePath` arrives through `FormData` with `ui.js`, and what a plain no-JS form post sends.
  3. Edge and Firefox aren't available in this session, so mark them **unverified** in the report.
- [ ] **Spike 2: SVG under CSP.** Render an SVG using `x`, `y`, `width` and `points` attributes and a `class`-driven animation under the production CSP. Record any console CSP violations.
- [ ] **Security review (architect):** review the W0 diff against the spec §9 security list. Fix every finding before the report.
- [ ] **Full verification:**
  - `uv run pytest -q`: the full suite, with hardware and e2e tests as in CI.
  - `uv run ruff check .`
  - `uv run ruff format --check .`
- [ ] **Screenshots:** in the built-in browser, run a local controller with the portal and console, taking sign-in, the signed-in shell and the console refusal at 1440 and 375 px.
- [ ] **W0 report:** changes, test commands and results, screenshots, limitations, and unmet acceptance criteria.

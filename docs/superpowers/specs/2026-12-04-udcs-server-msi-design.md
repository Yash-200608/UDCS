# UDCS Server installer (`udcs-server-<version>-x64.msi`): design

_2026-12-04. Branch `feature/udcs-web-interfaces`. Status: **approved by the founder 2026-12-04, with console W4 to be built first on this branch** (see "Build order" below)._

## Build order (founder, 2026-12-04)

1. **Merge origin/main into this branch.** main holds the finished console W4 from M6 (`3aeb56c`, `6d761d9`), migrations 0009/0010, and the agent MSI tooling (`installer/windows/UDCSAgent.wxs`, `tools/build_msi.py`, `tools/inspect_msi.ps1`, `tools/acceptance/msi_install_check.ps1`, `tools/make_trial_tls.py`). This replaces the founder's earlier "keep M6 out" instruction (founder, 2026-12-04, after the M6 session's note).
2. **Verify main's console against the W4 acceptance criteria** in a real browser, and fix any gaps.
3. Then the server MSI, as designed below. It reuses the agent MSI tooling and gets its **own UpgradeCode**. Once step 2 passes, the "Known product gap" section no longer applies.

**Firewall:** the M6 session suggested Domain and Private profiles only. The founder re-confirmed **443/8443 on all profiles, Public included** (2026-12-04).

**Lessons from the agent MSI (fixed on main; the server MSI must follow them):**
- MSI formatted strings swallow `[..]` and `{..}` in custom-action command lines.
- Pass PowerShell scripts with `-EncodedCommand`; nested quotes break `powershell.exe`.
- Use WixQuietExec64 for deferred custom actions.
- Schedule the major upgrade `afterInstallValidate`.
- Under StrictMode, wrap function returns in `@()` before `.Count`.
- Run `tools/inspect_msi.ps1` before any install test.

**Lab facts (from the M6 session):** the lab PCs are domain-joined, on Windows Education build 26300. Their IPs change at boot, so agents must reach the controller by its DNS name. That makes `SERVER_NAME` a DNS name, not an IP. The current trial controller runs from a repo clone on port 8443; the MSI's controller on the same port will clash with it unless that clone is stopped first.

Claim labels follow CLAUDE.md: **[V]** verified fact, **[A]** assumption, **[P]** proposed design.

## Intent

One installer sets up a working UDCS server on a Windows PC: the controller, the research portal and the IT console. Whoever installs it (university IT, or the founder for the pilot) should need **as few steps as possible**: double-click, accept, then create the first administrator in the browser.

Success means:
- the installer is run once, as an administrator;
- three services are running;
- the portal opens at `https://<server-name>/`;
- the console opens at `https://<server-name>:8444/`;
- the first administrator is created on a first-run page;
- lab PCs can enroll by pointing the existing agent MSI at `https://<server-name>:8443`, with the exported `ca.pem`.

## Decisions (founder, 2026-12-04)

| Topic | Decision |
|---|---|
| Scope | **The whole server in one MSI**: controller, portal and console |
| Database | **SQLite by default**, with **PostgreSQL optional** through one property (`DATABASE_URL`) |
| First administrator | **A first-run page in the console**, restricted to the server itself and to while no users exist. It is unlocked by a one-time setup code that the installer writes to an admin-only file. No password ever passes through the MSI |
| Service model | **Option A: three Windows services** (`UDCSController`, `UDCSPortal`, `UDCSConsole`), using the same pywin32 service-host pattern as the node agent |
| Ports | Portal **443**, console **8444**, controller **8443** (agents and web apps) |

## Approaches considered

| Option | What it means | Trade-off | Outcome |
|---|---|---|---|
| **A** | Three pywin32 services | Windows restarts each one independently; reuses proven agent code; three entries in Services | **Chosen** |
| B | One supervising service running three child processes | One switch to flip, but new supervisor code with its own failure modes | Rejected |
| C | Third-party service wrappers (NSSM, WinSW) | An extra binary to vet and patch, with no gain over A | Dropped |

## Goals

- **Install:** one double-click (or one `msiexec /qn` line with properties for IT tooling).
- **No other prerequisites:** no Python, no PostgreSQL and no certificate needed beforehand.
- **Secure by default:**
  - HTTPS on every port;
  - least-privilege service accounts;
  - admin-only secrets;
  - the controller trusts only the two local web apps as proxies;
  - user code stays **disabled**, as it is everywhere.
- **Upgrade in place:** keeps data, configuration and certificates.
- **Uninstall:** keeps data unless `REMOVEDATA=1`.

## Non-goals and anti-goals

- No code signing in this milestone. The MSI is unsigned, as the agent MSI is. Signing is an organisational step, documented.
- No high availability, multiple workers, or reverse proxy. These stay as accepted pilot limits R1/R2.
- No automatic migration from SQLite to PostgreSQL.
- **Anti-goals:**
  - A password in MSI properties or logs.
  - The controller trusting arbitrary forwarded-IP headers.
  - Turning user-code execution on.
  - Importing a CA into the machine's trust store whose private key still exists.
  - Bundling the M6 console work. The founder decided to keep M6 out of this branch.

## Known product gap (visible to the founder)

**[V]** On this branch the console is still the W0 shell: sign-in, the admin check, and an empty overview. Node approval, enrollment keys, users and audit live on the M6 branch, which is not merged here.

**[V]** The controller command line has only `migrate`, `create-admin`, `create-enrollment-key` and `serve`.

**Founder decision, 2026-12-04: no new CLI commands.**
- Lab PCs join through **auto-approving enrollment keys**: `udcs-controller create-enrollment-key --auto-approve` in the admin shell.
- Researcher and student accounts are created by **calling the API directly** (`POST /api/v1/admin/users` with an admin session).

The Start-menu **"UDCS admin shell"** opens PowerShell with the command line ready and the configuration loaded. Its README shows a copy-paste PowerShell example for creating a user through the API. Every node joining through an auto-approve key is still audited (`node.enrolled`).

## Design

### Payload and layout

- **Code:** `C:\Program Files\UDCS\Server\` (admin-writable only).
  - `python\`: a private CPython, copied as `tools/package_agent.py` does.
  - `site\`: only the runtime dependencies of `udcs-controller`, `udcs-portal`, `udcs-console`, `udcs-web-common` and the new `udcs-server` package, plus `pywin32` and `cryptography`.
  - `run_service.py` (`python.exe -I run_service.py <service>`).
  - `udcs-admin.ps1`: the admin shell.
- **Data:** `C:\ProgramData\UDCS\Server\`.

  | Path | Contents | Access |
  |---|---|---|
  | `config\controller.env`, `portal.env`, `console.env` | `UDCS_*` settings; may contain the PostgreSQL URL | SYSTEM, Administrators and the owning service account only |
  | `data\udcs.db`, `data\blobs\` | the SQLite database and blob store | the controller account |
  | `tls\` | `server.pem`, `server.key` (key: SYSTEM, Administrators and the three service accounts, read only), `ca.pem` | `ca.pem` readable by everyone |
  | `logs\` | one rotating log per service | — |
  | `setup-code.txt` | the one-time code | Administrators only; deleted once the first admin exists |
  | `tmp\portal\` | portal workspace and download temp | the portal account |

### New package `udcs-server` (uv workspace member `server/`)

- `udcs_server.service`: a pywin32 `ServiceFramework` per service. It reads its `.env` file into the environment, then runs the app the same way that app's `serve` already does: same TLS rules, `workers=1`, `proxy_headers=False`. It reports SCM status and logs to `logs\<service>.log`. Model it on `node_agent/src/udcs_agent/service.py`.
- `udcs_server.tls`: the trial-CA and certificate generator, ported from `tools/make_trial_tls.py` on the M6 branch (port the code; don't merge the branch).
  - The certificate's names add `localhost`, `127.0.0.1` and `::1` to the host name, FQDN and IPv4 addresses.
  - The CA key is discarded after signing.
- `udcs_server.configure`: the idempotent configuration step, run by the MSI's deferred custom action. It does the following:
  1. Create the folders and apply the ACLs.
  2. TLS: use `CERT_FILE` and `KEY_FILE` if they were given; otherwise generate a certificate if none exists. Never overwrite existing certificates.
  3. Write the three `.env` files from the MSI properties, keeping existing values on upgrade.
  4. Migrate the database (`upgrade_to_head`).
  5. If no users exist: generate a setup code (128-bit, base32), store only its SHA-256 in `controller.env` as `UDCS_SETUP_CODE_SHA256`, and write the plain code to `setup-code.txt`.
  6. Register the three services: delayed auto-start, a recovery action of restart after 10 s / 30 s / 60 s, and virtual accounts `NT SERVICE\UDCS*`. The portal and console depend on the controller.
  7. Add the Windows Firewall rules for 443 and 8443 on **all profiles, Domain, Private and Public** (founder decision, 2026-12-04, for the fewest steps). The console's 8444 is restricted to `LocalSubnet` by default (property `CONSOLE_SCOPE`). **Risk accepted by the founder:** on a Public network, such as cafe Wi-Fi, the portal and controller are reachable by anyone on that network. HTTPS, the sign-in rate limits, the admin role and auto-approve keys (secret, expiring) are what still protect it. This goes in the threat model.
  8. Start the services.
- `udcs_server.remove`: stop and delete the services and firewall rules. Delete data only when `REMOVEDATA=1`.

### Settings written by the installer

| Service | Settings |
|---|---|
| Controller | `UDCS_DATABASE_URL` (SQLite file URL, or `DATABASE_URL`), `UDCS_BLOB_DIR`, `UDCS_TRUSTED_PROXIES=127.0.0.1/32,::1/128`, `UDCS_LOG_JSON=true`, `UDCS_SETUP_CODE_SHA256` (while set up is pending). Serve arguments: host `0.0.0.0`, port 8443, TLS files |
| Portal | `UDCS_PORTAL_CONTROLLER_URL=https://localhost:8443`, `UDCS_PORTAL_CA_BUNDLE=…\tls\ca.pem`, `UDCS_PORTAL_PUBLIC_ORIGIN=https://<SERVER_NAME>`, `UDCS_PORTAL_TMP_DIR=…\tmp\portal`, host `0.0.0.0`, port 443, TLS files |
| Console | the same shape with `UDCS_CONSOLE_*`, port 8444, and origin `https://<SERVER_NAME>:8444` |

**[A]** `SERVER_NAME` defaults to the machine's FQDN. **[V]** Each web app enforces a single public origin through its Host and Origin checks, so users must use exactly that name. The exit dialog and the documentation state it. Accepting more than one name is out of scope.

### First administrator (controller and console changes)

**Controller:** new unauthenticated endpoint `POST /api/v1/setup/first-admin` with body `{code, username, display_name, password}`.
- It works only while `UDCS_SETUP_CODE_SHA256` is set **and** the users table is empty. Otherwise it returns 404, so it never reveals whether setup is pending.
- The code is checked with a constant-time comparison of its SHA-256 against the stored value.
- It uses the login rate limiter.
- It creates an `admin` with the existing password rules and writes an audit event `setup.first_admin`.
- After success it refuses every further request (because users now exist), and the configure step removes the code file and the hash on the next run.
- Tests cover all of the above.

**Console:** new `GET/POST /setup`.
- It is served only when the browser's TCP peer is loopback **and** the controller reports setup pending. Otherwise it returns 404.
- It is a form for the code, username, display name and password (twice), all CSRF-protected.
- On success it redirects to sign-in with "Administrator created".

**Installer exit dialog:**
- Text: "Open `C:\ProgramData\UDCS\Server\setup-code.txt` (administrators only) and enter the code on the page that opens."
- A checkbox, checked by default, opens `https://localhost:8444/setup` in the default browser.
- Start-menu shortcuts: **UDCS Portal**, **UDCS Console**, **UDCS admin shell**, **UDCS server folder** (opens `ProgramData\UDCS\Server`).

### TLS trust

- The generated CA's key is discarded after signing, so the CA can sign nothing further.
- The installer imports `ca.pem` into **this machine's** Trusted Root store. Then the browser on the server itself, and the portal and console's own calls to the controller, trust it. This happens only when the certificate was generated by the installer; a supplied campus certificate is never imported.
- **Limitation, stated plainly:** students' and IT's own PCs show a certificate warning unless they trust `ca.pem` too, or a campus certificate is supplied through `CERT_FILE`/`KEY_FILE`.
- The final dialog and the guide explain both options.

### MSI (WiX 5, built by `tools/build_server_msi.py`)

- Modelled on the agent's WiX source and build script on the M6 branch: copy the patterns, don't merge.
- **Identity:** a new, permanent `UpgradeCode`. `MajorUpgrade` scheduled `afterInstallValidate`.
- **Launch conditions:** 64-bit Windows, administrator rights.
- **Silent-install properties:** `SERVER_NAME`, `DATABASE_URL`, `CERT_FILE`, `KEY_FILE`, `CONSOLE_SCOPE`, `REMOVEDATA`.
  - `DATABASE_URL` is `Hidden`, because it may contain a password, and is passed to the custom action only through `CustomActionData`.
- **UI:** a welcome page, then one page with the server name (defaulting to the FQDN) and an optional "use an existing PostgreSQL database" field, then progress, then the exit dialog described above.
- **Custom actions:** deferred SYSTEM actions call `python.exe -I -m udcs_server.configure` and `udcs_server.remove`. Base64-encoded commands avoid MSI's property formatting, as the agent MSI learned.
- **Output:** the build prints the MSI's SHA-256.
- **Build requirements:** `dotnet tool restore` gives WiX 5. **[V]** The .NET SDK 8.0.428 is at `~/.dotnet`.

### Security notes

- **Least-privilege accounts:** virtual service accounts. **[A]** These can bind 443 on Windows without extra rights, because Windows has no privileged ports for plain sockets; this is to be verified during the install test.
- **Trusted proxies:** the controller trusts only loopback. Any local process could therefore choose its own forwarded address. On a dedicated server that's acceptable, and it's recorded in the threat model.
- **Secrets:** the setup code exists in plain text only in an Administrators-only file, until it is used. The database password only ever appears in `controller.env`, which has an ACL.
- **New threat-model rows:** setup-code brute force (rate limit plus 128-bit code), loopback-only setup, the private CA in the machine root store (no key), and the console bound on the LAN (scoped by the firewall).

## Testing and verification

- **Unit tests:** configure (an idempotent rerun, upgrade keeping values, no TLS overwrite, ACL calls), TLS names, the setup endpoint (every gate), the console `/setup` page (loopback-only, CSRF, 404 states), env-file parsing, and the service host started under a test harness.
- **Build:** `tools/build_server_msi.py` produces the MSI. An inspection script lists its tables and custom actions, and checks that `DATABASE_URL` is never logged.
- **Install test on this PC: needs founder approval**, because it changes system services, firewall and trust store. It covers install, the services running, the portal on 443, the console's `/setup` creating the admin, signing in, a lab agent enrolling against 8443 with `ca.pem`, an upgrade reinstall keeping data, then uninstall with and without `REMOVEDATA`. An acceptance script, like the agent's `msi_install_check.ps1`, records the evidence.
- **Security review** (security-auditor) before the report.

## Builder-check resolutions (orchestrator's calls, 2026-12-04)

1. **The setup page under the Host and Origin checks.**
   - The console's `/setup` route, and only that route, also accepts `Host`/`Origin` `localhost:8444` / `127.0.0.1:8444`, and only when the TCP peer is loopback.
   - Every other route keeps the single `public_origin`.
   - Tests cover a non-loopback peer with a `localhost` Host (refused) and other routes with `localhost` (refused).
2. **Setup status.** `GET /api/v1/setup/status` returns `{pending: bool}` **only to a loopback TCP peer**; everyone else gets 404. The console calls it over loopback.
3. **Setup code lifecycle.**
   - Storage: no database migration (M6 already uses `0009`). The hash lives in `ProgramData\UDCS\Server\config\setup-code.sha256`. Administrators get read/write; the controller account gets read and delete. The plain code is in `setup-code.txt` (Administrators only; the controller account gets delete).
   - On success the endpoint creates the admin, then deletes both files in the same request. If a delete fails, it logs a warning, and the endpoint still refuses afterwards because users exist.
   - "Pending" means the hash file exists **and** there are no users, so an emptied users table can't reopen setup without the hash file.
   - The configure step also removes leftovers when users exist.
4. **Certificates.**
   - The generated certificate is valid for **2 years**. Its names always include `SERVER_NAME` (plus the host name, FQDN, IPs, `localhost`, `127.0.0.1` and `::1`).
   - `udcs-server renew-tls`, available in the admin shell, issues a new CA and certificate, replaces the root-store entry, restarts the services, and prints that lab PCs need the new `ca.pem`.
   - Uninstall removes the installer-generated CA from the machine root store, matched by thumbprint and recorded at install.
5. **Ports in use.** Configure checks 443, 8443 and 8444 first, or the values of `PORTAL_PORT`, `CONTROLLER_PORT` and `CONSOLE_PORT`. If one is taken, the install fails with "Port N is in use by <process>; set <PROPERTY> to another port" and rolls back.
6. **Admin access.** Administrators and SYSTEM get full access to `data\` and `config\`, so the admin shell and migrations work.

## Left to the builder

- **Exact WiX dialog layout:** keep it minimal.
- **Log rotation:** use the size and count the agent uses.
- **Admin shell:** how `udcs-admin.ps1` loads `controller.env` (it must not echo secrets).
- **Service name to app mapping:** where it lives in `udcs_server`.

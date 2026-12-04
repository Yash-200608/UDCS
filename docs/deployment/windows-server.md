# UDCS Server on Windows (`udcs-server-<version>-x64.msi`)

One installer sets up the whole UDCS server on one Windows PC:

| Service | What it is | Port | Who reaches it |
|---|---|---|---|
| `UDCSController` | the API for lab agents and the two web apps | **8443** | lab PCs, and the portal/console on this PC |
| `UDCSPortal` | the research portal (students and researchers) | **443** | everyone on the network |
| `UDCSConsole` | the operations console (IT administrators) | **8444** | this PC's local subnet only (by default) |

Design: [`docs/superpowers/specs/2026-12-04-udcs-server-msi-design.md`](../superpowers/specs/2026-12-04-udcs-server-msi-design.md).

**Status [tested]:** the MSI builds and passes the inspection script. **[tested on one PC, 2026-12-04]:** `tools/acceptance/server_msi_install_check.ps1` passed all 19 checks on the acceptance PC (Windows 11 26300) with MSI sha256 `213e9ec5…`: silent install, three services running as virtual accounts, firewall rules, CA in the Root store, portal answering, first admin created through `/setup` (code files deleted, setup closed afterwards), console sign-in, uninstall keeping data, reinstall keeping the admin with no new setup code, and `REMOVEDATA=1` leaving nothing behind. Evidence: `docs/acceptance/data/machines/262cc47030b1/server-msi-install-check.json`. **[not yet verified]:** lab-agent enrolment against this server (needs a second PC), a version-to-version upgrade (needs two builds), a campus certificate, PostgreSQL, and non-English Windows.

## Before you install

1. **Pick the server's DNS name** (for example `udcs.campus.edu`), the name lab PCs and browsers will use. Lab PCs' addresses change at boot, and both web apps accept **only** this name, so use a DNS name, not an IP. Leave it blank to use this computer's full DNS name.
2. **Free ports 443, 8443 and 8444.** If a port is taken (IIS on 443, or a trial controller run from a repo clone on 8443), the installer stops before changing anything and says which process holds it and which property to set (for example `PORTAL_PORT=8080`). **Stop the trial controller first.**
3. Run the installer as an administrator on 64-bit Windows.

## Install

**Interactive:** double-click the MSI → Next → server name (and, optionally, a PostgreSQL URL) → Install. On the last page, leave "Open the setup page now" ticked.

**Silent:**

```powershell
msiexec /i udcs-server-0.1.0-x64.msi /qn SERVER_NAME=udcs.campus.edu
```

| Property | Default | Meaning |
|---|---|---|
| `SERVER_NAME` | this PC's FQDN | The one name the portal and console answer to |
| `DATABASE_URL` | built-in SQLite | An existing PostgreSQL database (`postgresql+psycopg://user:password@host/db`). Hidden in the MSI log. See the security notes |
| `CERT_FILE`, `KEY_FILE` | generate one | A campus certificate and key (PEM) instead of the generated one |
| `CONSOLE_SCOPE` | `localsubnet` | Who may reach the console: `localsubnet` or `any` |
| `PORTAL_PORT`, `CONTROLLER_PORT`, `CONSOLE_PORT` | 443, 8443, 8444 | Other ports |
| `REMOVEDATA` | (unset) | At uninstall, `1` also deletes `C:\ProgramData\UDCS\Server` |

## Create the first administrator

1. Open `C:\ProgramData\UDCS\Server\setup-code.txt`. Only administrators of this PC can.
2. The setup page opens at `https://localhost:8444/setup` (Start menu → UDCS Server → UDCS Console also works, once you have an account).
3. Enter the code, a username, a display name and a password (at least 12 characters).

The page works **only on the server itself** and **only until the first administrator exists**. Both the console and the controller check that the browser is on this PC; from anywhere else it is a 404. Once the administrator exists, the code files are deleted and setup stays closed, even if the user table is later emptied.

## Certificates

**Generated (default):** a private CA and a server certificate valid for **2 years**. Its names include the server name, this PC's names and addresses, `localhost`, `127.0.0.1` and `::1`. The CA's private key is discarded after signing, so it cannot sign anything else. The CA is added to **this PC's** Trusted Root store, so the browser on the server and the web apps trust it. Uninstall removes exactly that CA.

- **Other PCs** (students, IT, lab PCs) show a certificate warning unless they trust `C:\ProgramData\UDCS\Server\tls\ca.pem` too. Lab PCs get it through the agent MSI's `CA_BUNDLE`.
- **Renew** before it expires: in the UDCS admin shell run `udcs-server renew-tls`, then give every lab PC the new `ca.pem`.

**Campus certificate:** pass `CERT_FILE` and `KEY_FILE`. It is copied into `tls\` and never added to the Root store. The portal and console then call the controller at `https://<SERVER_NAME>:8443`, so the certificate must name `SERVER_NAME`. Python must also trust its CA. If it doesn't, set `UDCS_PORTAL_CA_BUNDLE` / `UDCS_CONSOLE_CA_BUNDLE` in `config\portal.env` / `config\console.env` to the campus CA file and restart those two services.

## Let lab PCs join

In the Start menu, open **UDCS admin shell** as an administrator:

```powershell
udcs-controller create-enrollment-key --created-by <your admin username> --lab "CS Lab B" --auto-approve
```

Then install the agent MSI on each lab PC (see [windows-agent.md](windows-agent.md)) with `CONTROLLER_URL=https://<SERVER_NAME>:8443`, the printed key and `CA_BUNDLE` = a copy of `ca.pem`. Nodes, keys, users, jobs and the audit log are in the console at `https://<SERVER_NAME>:8444/`.

## Where things are

| Path | What |
|---|---|
| `C:\Program Files\UDCS\Server\` | code, with a private Python (administrators only can change it) |
| `C:\ProgramData\UDCS\Server\config\*.env` | settings, one file per service, each readable by its own service only. Edit, then restart that service |
| `...\data\udcs.db`, `...\data\blobs\` | the SQLite database and stored files |
| `...\tls\` | `server.pem`, `server.key`, `ca.pem` |
| `...\logs\` | `controller.log`, `portal.log`, `console.log` (rotated, 5 MiB × 3) |

## Upgrade and uninstall

- **Upgrade:** run the newer MSI. Settings, the database, certificates and accounts stay, the database is migrated, and the services restart.
- **Uninstall** (Apps & features, or `msiexec /x`): removes the services, the firewall rules, the Start-menu entries and the generated CA from the Root store. **Data stays** unless `REMOVEDATA=1`.

## Security notes

- **Firewall: 443 and 8443 are open on every profile, Public included** (founder decision, 2026-12-04: the fewest steps). On a network Windows treats as Public, such as café Wi-Fi, anyone there can reach the portal and the controller. HTTPS, sign-in rate limits, admin roles and expiring enrollment keys still apply. Threat model T57.
- The services run as virtual accounts (`NT SERVICE\UDCS*`), not as SYSTEM.
- The controller trusts `X-Forwarded-For` only from this PC (the web apps). Any process on this PC could therefore claim a client address, which is acceptable on a dedicated server. Threat model T58.
- **A PostgreSQL password** given as `DATABASE_URL` is hidden from the MSI log, but it is on the configure step's command line while that runs (as SYSTEM, during the install). To avoid even that, install with SQLite or without `DATABASE_URL`, then put the URL in `config\controller.env` and restart `UDCSController`.

# Deploying the UDCS portal and console

Operator notes for `udcs-portal serve` and `udcs-console serve` (W0), and the one controller setting they need (`UDCS_TRUSTED_PROXIES`, W1). These cover what the code enforces and the limits you need to plan around.

## Give each app its own hostname

**Serve the portal and the console on different hostnames**, for example `udcs.campus.edu` and `udcs-console.campus.edu`. Don't serve them as `udcs.campus.edu:8601` and `udcs.campus.edu:8602`.

**Why:**
- Browser cookies are scoped to the host, not the port (RFC 6265, section 8.5). Two apps on one hostname share one cookie jar, even with `__Host-` cookies.
- Each app uses its own cookie name (`__Host-udcs_portal`, `__Host-udcs_console`), so they don't overwrite each other's session.
- But the console's session cookie is still sent to the portal's port, and the portal's to the console's. Anything on that hostname, on any port, can read or set them.
- A console administrator's session is the most valuable credential the BFF holds. It should never be sent to a page that students use.

**What to set:**
- Give each app its own `public_origin` (`UDCS_PORTAL_PUBLIC_ORIGIN`, `UDCS_CONSOLE_PUBLIC_ORIGIN`), each an `https://` origin with its own hostname.
- `serve()` refuses a non-loopback bind without TLS, or with a `public_origin` that isn't `https://`.
- Each app's Host check accepts only its own `public_origin` host and port.

## Tell the controller to trust the BFF hosts (`UDCS_TRUSTED_PROXIES`)

The BFF calls the controller on the browser's behalf, so the controller's TCP peer for every web sign-in is the BFF host. The BFF sends `X-Forwarded-For` with the browser's address (it overwrites any value the browser sent). **The controller ignores that header unless the BFF's address is in `UDCS_TRUSTED_PROXIES`.** The setting is empty by default, and then the controller behaves exactly as before W1. `udcs-controller serve` runs uvicorn with its own proxy-header handling off (`proxy_headers=False`), so uvicorn's `FORWARDED_ALLOW_IPS` and its default trust of `127.0.0.1` have no effect: a client on the controller host can't forge its address either.

**What to set, on the controller host:**

```
UDCS_TRUSTED_PROXIES=10.20.0.11,10.20.0.12
```

- The same list exempts these hosts from the controller's limit of 64 connections per address (`UDCS_MAX_CONNECTIONS_PER_ADDRESS`); every web user shares the app's address, so an unlisted app on another host has its connections dropped under load. An app on the controller's own host is exempt without being listed.
- List the address of each portal and console host **as the controller sees it**: the source address of the BFF's connection, not its public hostname. If a load balancer or NAT sits between the BFF and the controller, that is the address to list (and that device must preserve the BFF's `X-Forwarded-For`).
- A comma-separated list or a JSON list (`["10.20.0.11", "10.20.0.0/28"]`). A bare address means that one host (`/32` or `/128`); a network covers every host in it, so keep networks as small as possible.
- The controller refuses to start on an entry it can't parse, with host bits set (`10.20.0.11/24`), with a zone id, in IPv4-mapped form (write the IPv4 form), or that is wider than `/8` (IPv4) or `/32` (IPv6), which includes the trust-everything `0.0.0.0/0` and `::/0`. At startup it logs the parsed list at INFO and warns about any IPv4 network wider than `/24` or IPv6 network wider than `/64`.
- **Only list hosts you control that overwrite `X-Forwarded-For`.** Any host in the list can make the controller believe any client address it likes, for the login and enrollment limits, audit records, session records and node `last_seen_ip`.

**How the controller reads the header.** Only when the TCP peer is trusted, it reads the `X-Forwarded-For` entries from right to left, skips entries that are themselves trusted, and uses the first untrusted one. If an entry it reaches is not a bare IP address (a port, brackets, an empty entry, `unknown`), or every entry is trusted, it uses the TCP peer. The `Forwarded` header (RFC 7239) is ignored.

**Once it is set, the shared lockout is closed.** The controller's login limiter (`login_attempts_per_minute`, keyed on `<client ip>|<username>`) then keys on the browser's address, so an attacker exhausting the attempts for a username from one address no longer locks that user out for everyone signing in through the portal. Audit `client_ip` for web sign-ins is the browser's address. `web_common/tests/test_signin_limiter.py` tests both cases (`test_controller_lockout_is_per_browser_when_it_trusts_the_bff` and `..._remains_when_it_does_not_trust_the_bff`).

**If it is not set:**

- **Per-user lockout.** The controller can't tell browsers apart. If someone exhausts the attempts for a username through the portal, that user is locked out of the portal for about a minute, for everyone.
- **Audit records.** The controller's audit `client_ip` for web sign-ins is the BFF's address, not the browser's.
- **One shared failure budget.** Every portal and console user shares the controller's per-address limit on failed sign-ins (`UDCS_LOGIN_ATTEMPTS_PER_IP_PER_MINUTE`, 100). Each BFF lets one browser address cause 30 a minute, so four or more attacking addresses can lock everyone out of web sign-in for about a minute.

**What the BFF limits on its own (either way).** Each BFF limits sign-in attempts per browser address, before it calls the controller:
- `signin_attempts_per_minute` (10) per address and username;
- `signin_failures_per_ip_per_minute` (30) per address across all usernames. Successful sign-ins don't count, so a classroom behind one NAT address can still sign in many students at once.

These stop one address from spraying many usernames, and from hammering a single one. Without `UDCS_TRUSTED_PROXIES` they can't stop an attacker who stays under the BFF's per-user limit from spending the controller's per-username budget; with it, the controller's own limit is per browser address too.

## Browsers must connect to the BFF directly

`serve()` terminates TLS itself and ignores `X-Forwarded-*` headers. It keys its sign-in limits on the TCP peer address.

If you put a reverse proxy in front of the portal or console, every browser shares the proxy's address. The BFF's own limits then become campus-wide:
- 10 attempts a minute per username, for everyone;
- 30 failed attempts a minute, for everyone.

Don't put a reverse proxy in front of the BFF in W0.

## Other limits worth knowing

- **One worker, sessions in memory.** Sessions live in memory in one worker process. A restart signs everyone out.
- **Session caps.**
  - `max_sessions` (2000) in total.
  - `max_sessions_per_user` (5). A sixth sign-in by the same account ends that account's own oldest session.
  - When the store is full, an already-ended session is evicted before a live one.
- **Session cookie lifetime.** The session cookie has no lifetime of its own: it lasts until the browser closes. The server still ends a session after `idle_minutes` (30) without activity, or when the controller session expires, whichever comes first.
- **Request size.** Request bodies are limited to 64 KiB, and form uploads (file parts) are refused. A future upload route has to opt in to a larger limit explicitly.

# Deploying the UDCS portal and console

Operator notes for `udcs-portal serve` and `udcs-console serve` (W0). These cover what the code enforces and two limits you need to plan around. Neither is enforced by the software.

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

## Until W1: the controller sees one IP for every BFF sign-in

**The controller sees every sign-in made through a BFF as coming from that BFF's IP address**, until the controller's trusted-proxy setting (`UDCS_TRUSTED_PROXIES`, W1) is deployed and lists the BFF.

The BFF does send `X-Forwarded-For` with the browser's address. The controller ignores it until it is configured to trust the BFF.

**Consequences until then:**

- **Per-user lockout.** The controller's login limiter (`login_attempts_per_minute`, keyed on `<client ip>|<username>`) can't tell browsers apart. If someone exhausts the attempts for a username through the portal, that user is locked out of the portal for about a minute, for everyone.
- **What the BFF limits on its own.** Each BFF limits sign-in attempts per browser address, before it calls the controller:
  - `signin_attempts_per_minute` (10) per address and username;
  - `signin_failures_per_ip_per_minute` (30) per address across all usernames. Successful sign-ins don't count, so a classroom behind one NAT address can still sign in many students at once.
- **What that does and doesn't stop.** It stops one address from spraying many usernames, and from hammering a single one. It can't stop an attacker who stays under the BFF's per-user limit from spending the controller's per-username budget. That lockout remains until W1. A strict-xfail test (`test_controller_side_lockout_remains_until_w1_trusted_proxy`) records it.
- **Audit records.** The controller's audit `client_ip` for web sign-ins is the BFF's address, not the browser's.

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

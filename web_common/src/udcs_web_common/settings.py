"""Settings shared by the portal and the console.

Each app subclasses `WebSettings` with its own `env_prefix` (`UDCS_PORTAL_`,
`UDCS_CONSOLE_`), default `port` and `cookie_name`. Nothing here is a secret: the
controller token lives only in the in-memory session store.
"""

from __future__ import annotations

import re
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from udcs_shared.urls import is_loopback_host, url_problem

_COOKIE_NAME = re.compile(r"^__Host-[A-Za-z0-9_]{1,40}$")


def normal_origin(value: str) -> str | None:
    """scheme://host[:port] as browsers serialise an Origin (lower case, no default
    port, IPv6 in brackets), or None if `value` is not a bare http(s) origin. A trailing
    dot is kept: `portal.test.` is a different origin to a browser (and its cookies),
    so it must not compare equal to `portal.test`."""
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    host = parts.hostname or ""
    if scheme not in ("https", "http") or not host:
        return None
    if parts.path not in ("", "/") or parts.query or parts.fragment or parts.username:
        return None
    if parts.password or "@" in parts.netloc:
        return None
    if ":" in host:
        host = f"[{host}]"
    default = 443 if scheme == "https" else 80
    return f"{scheme}://{host}" + (f":{port}" if port and port != default else "")


class WebSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="UDCS_WEB_", extra="ignore")

    controller_url: str
    ca_bundle: Path | None = None
    # The origin browsers use to reach this app (scheme://host[:port]). Required for a
    # non-loopback bind; on loopback the request's own origin is used instead.
    public_origin: str | None = None
    host: str = "127.0.0.1"
    port: int = Field(default=8600, ge=1, le=65535)
    ssl_certfile: Path | None = None
    ssl_keyfile: Path | None = None
    idle_minutes: int = Field(default=30, ge=5, le=480)
    max_sessions: int = Field(default=2000, ge=1, le=100_000)
    # One account's sign-ins beyond this evict its own oldest session, not others'.
    max_sessions_per_user: int = Field(default=5, ge=1, le=1000)
    # BFF-side sign-in limits (ratelimit.py), per browser TCP peer: attempts per username,
    # and failed attempts across all usernames (spraying; successes are refunded).
    signin_attempts_per_minute: int = Field(default=10, ge=1, le=10_000)
    signin_failures_per_ip_per_minute: int = Field(default=30, ge=1, le=100_000)
    # Per-session token bucket for htmx poll routes (polling.poll_rate_limit).
    poll_rate_per_second: float = Field(default=3.0, gt=0, le=1000)
    poll_burst: int = Field(default=10, ge=1, le=1000)
    tmp_dir: Path = Field(default_factory=lambda: Path(tempfile.gettempdir()) / "udcs-web")
    max_concurrent_transfers: int = Field(default=4, ge=1, le=64)
    # Portal folder upload: overall time limit per upload, and total bytes of uploaded
    # workspaces one user may hold across all their sessions.
    upload_deadline_seconds: float = Field(default=900.0, gt=0, le=86_400)
    workspace_bytes_per_user: int = Field(default=2 * 2**30, ge=1)
    # Console only (server MSI): serve the first-run /setup page to a browser on the server
    # itself, addressed as https://localhost:<port>. Off by default.
    setup_route_enabled: bool = False
    log_json: bool = True
    cookie_name: str = "__Host-udcs_web"

    @field_validator("controller_url")
    @classmethod
    def _controller_url(cls, value: str) -> str:
        value = value.rstrip("/")
        host = urlsplit(value).hostname or ""
        # Plain http is accepted only to a controller on this machine (development).
        problem = url_problem(value, allow_insecure_http=is_loopback_host(host))
        if problem:
            raise ValueError(problem)
        return value

    @field_validator("public_origin")
    @classmethod
    def _public_origin(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normal = normal_origin(value)
        if normal is None:
            raise ValueError("public_origin must be scheme://host[:port], with no path")
        return normal

    @field_validator("cookie_name")
    @classmethod
    def _cookie_name(cls, value: str) -> str:
        # __Host- makes browsers refuse the cookie unless it is Secure, Path=/ and has no
        # Domain, so a sibling subdomain cannot plant or overwrite it.
        if not _COOKIE_NAME.match(value):
            raise ValueError("cookie_name must look like __Host-<letters, digits, _>")
        return value

    @property
    def tls_configured(self) -> bool:
        return self.ssl_certfile is not None and self.ssl_keyfile is not None

    @property
    def pre_cookie_name(self) -> str:
        """The short-lived cookie that carries the sign-in form's CSRF nonce."""
        return self.cookie_name + "_pre"

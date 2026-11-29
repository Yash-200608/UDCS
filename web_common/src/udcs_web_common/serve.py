"""`serve()`: the shared `udcs-portal serve` / `udcs-console serve` entry point.

Bind rules (checked before uvicorn starts, so a refused configuration never listens):
- the default bind is 127.0.0.1;
- a non-loopback host needs both --ssl-certfile and --ssl-keyfile (existing files):
  session cookies and controller tokens must never cross a network in the clear;
- a non-loopback host also needs `public_origin`, an https:// origin, which the Host
  and Origin checks compare against.

uvicorn always runs one worker (sessions are in memory, R1/R2), with no `Server`
header, no proxy-header trust (`X-Forwarded-*` from the network is ignored), no access
log of its own (security.WebMiddleware logs requests without query strings or headers)
and no logging config of its own (configure_web_logging owns the root logger).
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import uvicorn
from pydantic import ValidationError

from udcs_shared.urls import is_loopback_host
from udcs_web_common.logging import configure_web_logging
from udcs_web_common.settings import WebSettings


def bind_problem(settings: WebSettings) -> str | None:
    """Why this bind must be refused, or None."""
    cert, key = settings.ssl_certfile, settings.ssl_keyfile
    if (cert is None) != (key is None):
        return "TLS needs both --ssl-certfile and --ssl-keyfile"
    for path in (cert, key):
        if path is not None and not Path(path).is_file():
            return f"TLS file not found: {path}"
    if is_loopback_host(settings.host):
        return None
    if not settings.tls_configured:
        return (
            f"refusing to listen on {settings.host} without TLS: "
            "pass --ssl-certfile and --ssl-keyfile, or bind 127.0.0.1"
        )
    if not settings.public_origin:
        return (
            f"refusing to listen on {settings.host} without public_origin: set it to the "
            "https:// origin browsers use to reach this app"
        )
    if not settings.public_origin.startswith("https://"):
        return (
            f"refusing to listen on {settings.host} with public_origin "
            f"{settings.public_origin}: it must be an https:// origin (the session cookies "
            "are Secure and the Origin check compares the scheme)"
        )
    return None


def _parser(prog: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=prog, description="Run the web app.")
    parser.add_argument("--host", help="interface to bind (default 127.0.0.1)")
    parser.add_argument("--port", type=int, help="TCP port")
    parser.add_argument("--ssl-certfile", help="TLS certificate (PEM)")
    parser.add_argument("--ssl-keyfile", help="TLS private key (PEM)")
    return parser


def serve(
    argv: Sequence[str] | None,
    *,
    prog: str,
    settings_cls: type[WebSettings],
    app_factory: Callable[[WebSettings], Any],
) -> int:
    """Parse arguments, validate settings and the bind, then run uvicorn. Returns the
    process exit code: 0 after a clean stop, 2 for a refused or invalid configuration."""
    try:
        args = _parser(prog).parse_args(argv)
    except SystemExit as exc:  # argparse has already printed the usage and the reason
        return exc.code if isinstance(exc.code, int) else 2

    overrides: dict[str, Any] = {
        key: value
        for key, value in (
            ("host", args.host),
            ("port", args.port),
            ("ssl_certfile", args.ssl_certfile),
            ("ssl_keyfile", args.ssl_keyfile),
        )
        if value is not None
    }
    try:
        settings = settings_cls(**overrides)
    except ValidationError as exc:
        for error in exc.errors():
            field = ".".join(str(part) for part in error["loc"]) or "settings"
            print(f"{prog}: invalid setting {field}: {error['msg']}", file=sys.stderr)
        return 2

    problem = bind_problem(settings)
    if problem:
        print(f"{prog}: {problem}", file=sys.stderr)
        return 2

    configure_web_logging(json_output=settings.log_json)
    app = app_factory(settings)
    uvicorn.run(
        app,
        host=settings.host,
        port=settings.port,
        ssl_certfile=str(settings.ssl_certfile) if settings.ssl_certfile else None,
        ssl_keyfile=str(settings.ssl_keyfile) if settings.ssl_keyfile else None,
        workers=1,
        server_header=False,
        proxy_headers=False,
        log_config=None,
        access_log=False,
    )
    return 0

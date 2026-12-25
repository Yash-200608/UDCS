"""Windows service host for the three UDCS server services (pywin32).

Registered by udcs_server.configure as
    "<Program Files>\\UDCS\\Server\\python\\python.exe" -I "<...>\\run_service.py" <Name>
under the virtual account NT SERVICE\\<Name>. Each service reads its settings file
(config\\<env>.env) into the environment and runs its app the same way its own `serve`
does: TLS required off loopback, uvicorn's proxy-header handling off, one worker.

Modelled on node_agent/src/udcs_agent/service.py.
"""

from __future__ import annotations

import logging
import os
import sys
import threading
from dataclasses import dataclass

import uvicorn

from udcs_server import envfile
from udcs_server.paths import Layout

logger = logging.getLogger("udcs.server.service")


class ServiceConfigError(RuntimeError):
    """The settings would make the service unsafe or unable to start."""


@dataclass(frozen=True)
class ServiceSpec:
    name: str
    env: str  # config\<env>.env and logs\<env>.log
    display_name: str


SERVICES: dict[str, ServiceSpec] = {
    "UDCSController": ServiceSpec("UDCSController", "controller", "UDCS Controller"),
    "UDCSPortal": ServiceSpec("UDCSPortal", "portal", "UDCS Portal"),
    "UDCSConsole": ServiceSpec("UDCSConsole", "console", "UDCS Console"),
}


def load_env(path) -> None:
    """Put the settings file into this process's environment. Values are never logged."""
    for key, value in envfile.read(path).items():
        os.environ[key] = value


def _uvicorn_config(app, *, host: str, port: int, cert: str | None, key: str | None, **options):
    return uvicorn.Config(
        app,
        host=host,
        port=port,
        ssl_certfile=cert,
        ssl_keyfile=key,
        workers=1,
        server_header=False,
        # uvicorn would otherwise believe X-Forwarded-For from loopback and rewrite the TCP
        # peer, bypassing UDCS_TRUSTED_PROXIES and the setup endpoints' loopback check.
        proxy_headers=False,
        forwarded_allow_ips=[],
        log_config=None,
        access_log=False,
        **options,
    )


def _controller_server() -> uvicorn.Server:
    from udcs_controller.config import Settings
    from udcs_controller.core.connections import connection_options
    from udcs_controller.main import create_app
    from udcs_shared.urls import is_loopback_host

    host = os.environ.get("UDCS_SERVER_HOST", "127.0.0.1")
    port = int(os.environ.get("UDCS_SERVER_PORT", "8443"))
    cert = os.environ.get("UDCS_SERVER_SSL_CERTFILE") or None
    key = os.environ.get("UDCS_SERVER_SSL_KEYFILE") or None
    if bool(cert) != bool(key):
        raise ServiceConfigError("UDCS_SERVER_SSL_CERTFILE and _KEYFILE must be set together")
    if not cert and not is_loopback_host(host):
        raise ServiceConfigError("refusing plaintext HTTP on a non-loopback address")
    settings = Settings()
    config = _uvicorn_config(
        create_app(settings),
        host=host,
        port=port,
        cert=cert,
        key=key,
        **connection_options(settings),
    )
    return uvicorn.Server(config)


def _web_server(settings_cls, app_factory) -> uvicorn.Server:
    from pydantic import ValidationError

    from udcs_web_common.serve import bind_problem

    try:
        settings = settings_cls()
    except ValidationError as exc:
        fields = ", ".join(".".join(str(p) for p in e["loc"]) for e in exc.errors())
        raise ServiceConfigError(f"invalid settings: {fields}") from None
    problem = bind_problem(settings)
    if problem:
        raise ServiceConfigError(problem)
    app = app_factory(settings)
    cert = str(settings.ssl_certfile) if settings.ssl_certfile else None
    key = str(settings.ssl_keyfile) if settings.ssl_keyfile else None
    return uvicorn.Server(
        _uvicorn_config(app, host=settings.host, port=settings.port, cert=cert, key=key)
    )


def build_server(name: str) -> uvicorn.Server:
    """The uvicorn server for one service, from settings already in the environment."""
    if name == "UDCSController":
        return _controller_server()
    if name == "UDCSPortal":
        from udcs_portal.app import create_portal_app
        from udcs_portal.settings import PortalSettings

        return _web_server(PortalSettings, create_portal_app)
    if name == "UDCSConsole":
        from udcs_console.app import create_console_app
        from udcs_console.settings import ConsoleSettings

        return _web_server(ConsoleSettings, create_console_app)
    raise ServiceConfigError(f"unknown service {name!r}")


def configure_service_logging(spec: ServiceSpec, layout: Layout) -> None:
    log_file = layout.logs / f"{spec.env}.log"
    if spec.name == "UDCSController":
        from udcs_shared.logs import configure_logging

        configure_logging("INFO", json_output=True, log_file=log_file)
    else:
        from udcs_web_common.logging import configure_web_logging

        configure_web_logging(json_output=True, log_file=log_file)


def run_until_stopped(server: uvicorn.Server, stop: threading.Event) -> None:
    """Run uvicorn in this thread; a stop request sets should_exit from the SCM thread."""

    def watch() -> None:
        stop.wait()
        server.should_exit = True

    threading.Thread(target=watch, name="stop-watch", daemon=True).start()
    server.run()


def _service_class(spec: ServiceSpec):
    import servicemanager
    import win32service
    import win32serviceutil

    class UdcsServerService(win32serviceutil.ServiceFramework):
        _svc_name_ = spec.name
        _svc_display_name_ = spec.display_name

        def __init__(self, args) -> None:
            super().__init__(args)
            self._stop = threading.Event()

        def SvcStop(self) -> None:
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=15_000)
            self._stop.set()

        def SvcShutdown(self) -> None:
            self.SvcStop()

        def SvcDoRun(self) -> None:
            layout = Layout.default()
            configure_service_logging(spec, layout)
            code = 0
            try:
                load_env(layout.env_file(spec.env))
                run_until_stopped(build_server(spec.name), self._stop)
            except Exception:
                logger.exception("%s failed", spec.name)
                code = 1
            try:
                servicemanager.LogInfoMsg(f"{spec.name} stopped (exit {code})")
            except Exception:
                logger.warning("event log write failed", exc_info=True)
            if code:
                # Exiting without SERVICE_STOPPED is a failure to the SCM, so the configured
                # recovery (restart after 10 s / 30 s / 60 s) applies.
                logging.shutdown()
                os._exit(code)

    return UdcsServerService


def main(argv: list[str] | None = None) -> None:
    import servicemanager
    import win32serviceutil

    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] not in SERVICES:
        raise SystemExit(f"usage: run_service.py {{{'|'.join(SERVICES)}}} [debug]")
    cls = _service_class(SERVICES[argv[0]])
    if len(argv) == 1:  # started by the SCM
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(cls)
        servicemanager.StartServiceCtrlDispatcher()
    else:  # developer use: run_service.py UDCSController debug
        win32serviceutil.HandleCommandLine(cls, argv=[sys.argv[0], *argv[1:]])

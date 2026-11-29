"""`udcs-console`: serve the administrator console."""

from __future__ import annotations

from collections.abc import Sequence

from udcs_console.app import create_console_app
from udcs_console.settings import ConsoleSettings
from udcs_web_common.serve import serve


def main(argv: Sequence[str] | None = None) -> int:
    return serve(
        argv, prog="udcs-console", settings_cls=ConsoleSettings, app_factory=create_console_app
    )

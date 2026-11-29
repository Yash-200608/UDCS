"""`udcs-portal`: serve the researcher portal."""

from __future__ import annotations

from collections.abc import Sequence

from udcs_portal.app import create_portal_app
from udcs_portal.settings import PortalSettings
from udcs_web_common.serve import serve


def main(argv: Sequence[str] | None = None) -> int:
    return serve(
        argv, prog="udcs-portal", settings_cls=PortalSettings, app_factory=create_portal_app
    )

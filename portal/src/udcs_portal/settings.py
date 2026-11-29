"""Portal settings: `UDCS_PORTAL_*` environment variables, port 8601."""

from __future__ import annotations

from pydantic import Field
from pydantic_settings import SettingsConfigDict

from udcs_web_common.settings import WebSettings


class PortalSettings(WebSettings):
    model_config = SettingsConfigDict(env_prefix="UDCS_PORTAL_", extra="ignore")

    port: int = Field(default=8601, ge=1, le=65535)
    cookie_name: str = "__Host-udcs_portal"

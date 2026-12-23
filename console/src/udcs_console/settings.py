"""Console settings: `UDCS_CONSOLE_*` environment variables, port 8602."""

from __future__ import annotations

from pydantic import Field
from pydantic_settings import SettingsConfigDict

from udcs_web_common.settings import WebSettings


class ConsoleSettings(WebSettings):
    model_config = SettingsConfigDict(env_prefix="UDCS_CONSOLE_", extra="ignore")

    port: int = Field(default=8602, ge=1, le=65535)
    cookie_name: str = "__Host-udcs_console"

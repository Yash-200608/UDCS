"""Thin calls to the controller's admin API for the console pages (W4).

Every call goes through the signed-in administrator's `Api` (token per request, no
redirects followed, 5xx as transient ClientError). Errors other than the accepted status
codes raise `ClientError` carrying the controller's own `detail`, which pages show
verbatim (for example the 409 reason a user-code grant was refused).
"""

from __future__ import annotations

import re
import uuid
from typing import Any
from urllib.parse import quote

from fastapi import HTTPException

from udcs_client.api import Api
from udcs_client.output import ClientError

# The controller's package digest format (udcs_shared.packages.SHA256).
_DIGEST = re.compile(r"^[0-9a-f]{64}$")


def seg_id(value: str) -> str:
    """A path segment for a node, job, group, user or key id: canonical UUID text, else a
    404 page before any controller call (so `abc?x=1` can never reach a URL)."""
    try:
        return quote(str(uuid.UUID(value)), safe="")
    except ValueError:
        raise HTTPException(status_code=404) from None


def seg_digest(value: str) -> str:
    if not _DIGEST.fullmatch(value):
        raise HTTPException(status_code=404)
    return value


def get(api: Api, path: str, **params: Any) -> Any:
    query = {k: v for k, v in params.items() if v is not None and v != ""}
    return api._json("GET", path, params=query or None)


def get_page(api: Api, path: str, **params: Any) -> tuple[Any, str | None]:
    """A keyset-paged list (G3): the body and the opaque cursor for the next page."""
    query = {k: v for k, v in params.items() if v is not None and v != ""}
    response = api._call("GET", path, params=query or None)
    if response.status_code != 200:
        raise ClientError(
            f"GET {path}: HTTP {response.status_code}: {api._detail(response)}",
            status=response.status_code,
        )
    return response.json(), response.headers.get("X-Next-Cursor")


def post(api: Api, path: str, json: Any = None, ok: tuple[int, ...] = (200, 201)) -> Any:
    return api._json("POST", path, ok=ok, json=json)


def patch(api: Api, path: str, json: Any) -> Any:
    return api._json("PATCH", path, json=json)

"""Thin calls to the controller's admin API for the console pages (W4).

Every call goes through the signed-in administrator's `Api` (token per request, no
redirects followed, 5xx as transient ClientError). Errors other than the accepted status
codes raise `ClientError` carrying the controller's own `detail`, which pages show
verbatim (for example the 409 reason a user-code grant was refused).
"""

from __future__ import annotations

from typing import Any

from udcs_client.api import Api


def get(api: Api, path: str, **params: Any) -> Any:
    query = {k: v for k, v in params.items() if v is not None and v != ""}
    return api._json("GET", path, params=query or None)


def get_page(api: Api, path: str, **params: Any) -> tuple[Any, str | None]:
    """A keyset-paged list (G3): the body and the opaque cursor for the next page."""
    query = {k: v for k, v in params.items() if v is not None and v != ""}
    response = api._call("GET", path, params=query or None)
    if response.status_code != 200:
        api._json("GET", path, params=query or None)  # raises with the controller's detail
    return response.json(), response.headers.get("X-Next-Cursor")


def post(api: Api, path: str, json: Any = None, ok: tuple[int, ...] = (200, 201)) -> Any:
    return api._json("POST", path, ok=ok, json=json)


def patch(api: Api, path: str, json: Any) -> Any:
    return api._json("PATCH", path, json=json)

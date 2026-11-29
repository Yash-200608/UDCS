"""Opaque keyset cursors for newest-first listings.

A cursor is base64url (no padding) of the JSON ``{"t": <ISO 8601 with offset>, "id": <key>}``
naming the *last row of the page already returned*. The next page is every row strictly
older in ``(created_at, id)`` order, so rows that share a timestamp are neither lost nor
repeated across a page boundary.

The tie-break key is a UUID (stored as 32 hex digits) for jobs and audit events. A string
key is supported for listings keyed by name; it is recorded as ``"k": "s"`` so a cursor of
one kind is never accepted for the other.

A cursor is not a capability: callers always apply their own ownership filters, so a forged
cursor can only move a window over rows the caller may already see.
"""

from __future__ import annotations

import base64
import binascii
import json
import uuid
from datetime import UTC, datetime
from typing import Literal, overload
from urllib.parse import urlencode

from fastapi import Request, Response
from sqlalchemy import ColumnElement, bindparam, tuple_

MAX_CURSOR_CHARS = 512
MAX_STRING_KEY_CHARS = 256

Cursor = tuple[datetime, uuid.UUID | str]


def encode_cursor(created_at: datetime, key: uuid.UUID | str) -> str:
    """Encode the last row of a page. ``created_at`` must be timezone-aware."""
    if created_at.tzinfo is None:
        raise ValueError("cursor timestamps must be timezone-aware")
    payload: dict[str, str] = {"t": created_at.astimezone(UTC).isoformat()}
    if isinstance(key, uuid.UUID):
        payload["id"] = key.hex
    elif isinstance(key, str):
        payload["id"] = key
        payload["k"] = "s"
    else:
        raise ValueError("cursor key must be a UUID or a string")
    raw = json.dumps(payload, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


@overload
def decode_cursor(value: str) -> tuple[datetime, uuid.UUID]: ...
@overload
def decode_cursor(value: str, *, key: Literal["uuid"]) -> tuple[datetime, uuid.UUID]: ...
@overload
def decode_cursor(value: str, *, key: Literal["str"]) -> tuple[datetime, str]: ...
def decode_cursor(value: str, *, key: Literal["uuid", "str"] = "uuid") -> Cursor:
    """Decode a cursor; ``ValueError`` on anything malformed, whatever the cause."""
    if not isinstance(value, str) or not value or len(value) > MAX_CURSOR_CHARS:
        raise ValueError("invalid cursor")
    if not value.isascii():
        raise ValueError("invalid cursor")
    padded = value + "=" * (-len(value) % 4)
    try:
        payload = json.loads(base64.b64decode(padded, altchars=b"-_", validate=True))
    except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("invalid cursor") from exc
    if not isinstance(payload, dict):
        raise ValueError("invalid cursor")
    t, raw_key, kind = payload.get("t"), payload.get("id"), payload.get("k")
    if not isinstance(t, str) or not isinstance(raw_key, str):
        raise ValueError("invalid cursor")
    try:
        created_at = datetime.fromisoformat(t)
        if created_at.tzinfo is None:
            raise ValueError("invalid cursor")
        # Valid ISO 8601 can still fall outside datetime's range once normalised
        # (0001-01-01T00:00:00+14:00): astimezone() raises OverflowError, not ValueError.
        created_at = created_at.astimezone(UTC)
    except (ValueError, OverflowError, TypeError) as exc:
        raise ValueError("invalid cursor") from exc
    if key == "str":
        if kind != "s" or not raw_key or len(raw_key) > MAX_STRING_KEY_CHARS:
            raise ValueError("invalid cursor")
        return created_at, raw_key
    if kind is not None:
        raise ValueError("invalid cursor")
    try:
        return created_at, uuid.UUID(raw_key)
    except (ValueError, TypeError) as exc:
        raise ValueError("invalid cursor") from exc


def keyset_before(
    created_col: ColumnElement, id_col: ColumnElement, cursor: Cursor
) -> ColumnElement[bool]:
    """Rows strictly after ``cursor`` in newest-first order, as one row-value comparison
    ``(created_at, id) < (t, key)`` (SQLite >= 3.15, PostgreSQL), which equals
    ``created_at < t OR (created_at = t AND id < key)``.

    Both values are bound with the column's own type. ``tuple_(t, key)`` alone would bind
    ``t`` as the impl ``DateTime``, skipping UTCDateTime's normalisation: on SQLite a
    non-UTC offset would then compare as local wall time (pinned by
    test_keyset_predicate_matches_python_ordering).
    """
    t, key = cursor
    return tuple_(created_col, id_col) < tuple_(
        bindparam(None, t, type_=created_col.type), bindparam(None, key, type_=id_col.type)
    )


def set_next_page(request: Request, response: Response, cursor: str) -> None:
    """Advertise the next page: ``X-Next-Cursor`` and ``Link: <...>; rel="next"``.

    The link keeps every other query parameter and replaces ``before``.
    """
    params = [(k, v) for k, v in request.query_params.multi_items() if k != "before"]
    params.append(("before", cursor))
    response.headers["X-Next-Cursor"] = cursor
    response.headers["Link"] = f'<{request.url.path}?{urlencode(params)}>; rel="next"'

"""Data and environments: the approved environments and datasets (read only)."""

from __future__ import annotations

import re
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from starlette.responses import Response

from udcs_client.api import Api
from udcs_web_common.controller import api_for
from udcs_web_common.pages import error_page, render
from udcs_web_common.viewmodels.format import as_int, clean_text, format_bytes, format_time

router = APIRouter()

DIGEST = re.compile(r"^[0-9a-f]{64}$")
FILE_LIMIT = 200


def _row(item: dict) -> dict:
    digest = str(item.get("digest", ""))
    return {
        "digest": digest if DIGEST.fullmatch(digest) else "",
        "name": clean_text(item.get("name"), 64),
        "version": clean_text(item.get("version"), 64),
        # A dataset has no Python version: the manifest field is only a default there.
        "python": clean_text(item.get("python"), 16) if item.get("kind") != "dataset" else "",
        "platform": clean_text(item.get("platform"), 32),
        "size": format_bytes(item.get("total_bytes")),
        "files": item.get("files"),
        "approved": format_time(item.get("approved_at")),
    }


@router.get("/data")
def data_page(request: Request, api: Annotated[Api, Depends(api_for)]) -> Response:
    environments = [_row(i) for i in api.list_packages("environment")]
    datasets = [_row(i) for i in api.list_packages("dataset")]
    return render(request, "pages/data.html", {"environments": environments, "datasets": datasets})


def _not_found(request: Request) -> Response:
    return error_page(
        request,
        status_code=404,
        title="Not found",
        message="That environment or dataset doesn't exist, or it isn't approved.",
    )


@router.get("/data/{digest}")
def data_detail(request: Request, digest: str, api: Annotated[Api, Depends(api_for)]) -> Response:
    if not DIGEST.fullmatch(digest):
        return _not_found(request)
    package = api.package(digest)
    if (
        not package
        or not package.get("approved")
        or package.get("kind")
        not in (
            "environment",
            "dataset",
        )
    ):
        return _not_found(request)
    kind = package["kind"]
    manifest = package.get("manifest") or {}
    # The detail endpoint has no approval date; the approved list does.
    listed = next((i for i in api.list_packages(kind) if i.get("digest") == digest), {})
    files = manifest.get("files") or []
    lock = [
        f"{clean_text(r.get('name'), 80)}=={clean_text(r.get('version'), 40)}"
        for r in manifest.get("lock") or []
        if isinstance(r, dict)
    ]
    context = {
        "kind": kind,
        "row": _row(
            {
                **listed,
                "name": manifest.get("name"),
                "version": manifest.get("version"),
                "python": manifest.get("python"),
                "platform": manifest.get("platform"),
                "total_bytes": listed.get("total_bytes")
                or sum(as_int(f.get("size")) for f in files if isinstance(f, dict)),
                "files": len(files),
            }
        ),
        "lock": lock[:FILE_LIMIT],
        "digest": digest,
        "lock_more": max(0, len(lock) - FILE_LIMIT),
    }
    return render(request, "pages/data_detail.html", context)

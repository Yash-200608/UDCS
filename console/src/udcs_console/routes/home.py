"""The signed-in overview (a placeholder until W4)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Request
from starlette.responses import Response

from udcs_client.api import Api
from udcs_console.routes.admin import require_admin
from udcs_web_common.pages import render

# Every route on this router needs a current administrator (checked at the controller
# on each request, see admin.py). FastAPI caches the dependency per request, so a route
# that also takes the `Api` from it does not ask twice.
router = APIRouter(dependencies=[Depends(require_admin)])


@router.get("/")
def overview(request: Request, api: Annotated[Api, Depends(require_admin)]) -> Response:
    return render(request, "home_placeholder.html")

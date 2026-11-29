"""The signed-in overview (a placeholder until W4)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Request
from starlette.responses import Response

from udcs_client.api import Api
from udcs_web_common.controller import api_for
from udcs_web_common.pages import render

router = APIRouter()


@router.get("/")
def overview(request: Request, api: Annotated[Api, Depends(api_for)]) -> Response:
    # Ask the controller on every page load: a session revoked elsewhere (a user
    # deactivated by an admin) then ends here at once, not at the BFF's idle timeout.
    api.me()
    return render(request, "home_placeholder.html")

"""Account: who you are and when this session ends. No password form (ask UDCS IT)."""

from __future__ import annotations

from fastapi import APIRouter, Request
from starlette.responses import Response

from udcs_web_common.pages import render
from udcs_web_common.sessions import current_session
from udcs_web_common.viewmodels.format import clean_text, format_time

router = APIRouter()

ROLES = {"student": "Student", "researcher": "Researcher", "admin": "Administrator"}


@router.get("/account")
def account(request: Request) -> Response:
    session = current_session(request)
    user = session.user
    role = str(user.get("role", ""))
    context = {
        "who": {
            "display_name": clean_text(user.get("display_name"), 80),
            "username": clean_text(user.get("username"), 64),
            "role": ROLES.get(role, clean_text(role, 32).capitalize()),
        },
        "expires": format_time(session.expires_at),
        "idle_minutes": request.app.state.settings.idle_minutes,
    }
    return render(request, "pages/account.html", context)

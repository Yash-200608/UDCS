"""The admin role is checked on every console request, not only at sign-in (finding L1)."""

from __future__ import annotations

from fastapi.routing import iter_route_contexts
from sqlalchemy import update

from udcs_console.routes.admin import require_admin
from udcs_controller.auth.models import User
from udcs_controller.auth.permissions import Role

COOKIE = "__Host-udcs_console"
# /setup is the first-run page (server MSI). It is reachable before any admin exists, so it
# cannot require one; its gate is a loopback TCP peer plus the controller reporting setup
# pending (console/tests/test_setup_page.py).
EXEMPT = {"/signin", "/signout", "/setup", "/static/{name:path}"}


def set_user(controller, username: str, **values) -> None:
    with controller.state.sessionmaker() as db:
        db.execute(update(User).where(User.username == username).values(**values))
        db.commit()


def test_demoted_admin_is_refused_signed_out_and_logged_out(
    browser, console_app, controller, issued_tokens, h
):
    assert browser.signin("root").status_code == 303
    assert browser.get("/").status_code == 200
    set_user(controller, "root", role=Role.STUDENT)

    response = browser.get("/")
    assert response.status_code == 403
    assert "Administrators only" in response.text
    assert "This console is for UDCS administrators." in response.text
    (cleared,) = [c for c in response.headers.get_list("set-cookie") if c.startswith(COOKIE + "=")]
    assert "Max-Age=0" in cleared and "Secure" in cleared and "Path=/" in cleared
    assert browser.client.cookies.get(COOKIE) is None
    assert len(console_app.state.store) == 0
    assert h.controller_me(controller, issued_tokens[0]) == 401

    again = browser.get("/")  # no session any more: back to sign-in
    assert again.status_code == 303
    assert again.headers["location"].startswith("/signin")


def test_each_request_refreshes_the_session_user(browser, console_app, controller):
    assert browser.signin("root").status_code == 303
    set_user(controller, "root", display_name="Root Renamed")
    page = browser.get("/")
    assert page.status_code == 200
    assert "Root Renamed" in page.text
    (session,) = console_app.state.store.drain()
    assert session.user["display_name"] == "Root Renamed"


def _calls(dependant) -> set:
    found = set()
    for dep in dependant.dependencies:
        found.add(dep.call)
        found |= _calls(dep)
    return found


def test_every_console_route_requires_admin(console_app):
    """Guards future routes: each one, as FastAPI will run it (router dependencies
    included), depends on require_admin unless it is one of the exempt paths."""
    checked = []
    for context in iter_route_contexts(console_app.routes):
        if context.path in EXEMPT:
            continue
        assert require_admin in _calls(context.dependant), context.path
        checked.append(context.path)
    assert "/" in checked

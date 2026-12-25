"""The credential check `core.body_limits` makes before it reads a large body.

It applies the same functions as the route dependencies, so a caller they would turn away with
401 or 403, for the credential or the permission, is turned away here, without the body. It only
admits the body: the dependency runs again afterwards and remains what authorizes the request.
"""

from __future__ import annotations

from fastapi.concurrency import run_in_threadpool
from fastapi.security import HTTPAuthorizationCredentials
from starlette.requests import Request

from udcs_controller.auth.deps import bearer_scheme, get_auth_context, require
from udcs_controller.auth.permissions import Permission
from udcs_controller.nodes.deps import check_node_credential


def _check(
    app,
    kind: str,
    permission: Permission | None,
    credentials: HTTPAuthorizationCredentials | None,
) -> None:
    # Closing rolls back, so nothing is written (a rotated credential is promoted by the
    # route), and no connection is held while the body arrives.
    with app.state.sessionmaker() as db:
        now = app.state.clock()
        if kind == "user":
            auth = get_auth_context(credentials, db, now)
            if permission is not None:
                require(permission)(auth)
        elif kind == "node":
            check_node_credential(db, credentials, now=now)
        else:
            raise ValueError(f"unknown credential kind: {kind}")


async def check_credential(scope, kind: str, permission: Permission | None) -> None:
    """Raises HTTPException unless the request carries a live credential of this kind, whose
    user holds `permission`."""
    request = Request(scope)
    credentials = await bearer_scheme(request)
    await run_in_threadpool(_check, request.app, kind, permission, credentials)

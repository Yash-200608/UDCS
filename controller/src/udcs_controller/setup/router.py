"""First-administrator setup for a fresh server install.

Open only when all of these hold:
- the TCP peer is loopback (the console BFF on the server itself). This is
  `request.client.host`, never `client_ip()`: the BFF is a trusted proxy, so `client_ip()`
  would return the remote browser's address;
- the installer's setup-code hash file exists;
- no user exists.

Otherwise both routes answer 404, exactly like an unknown route, so nothing reveals whether
setup is pending.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import threading
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from udcs_controller.audit.models import ActorType
from udcs_controller.audit.service import record_event
from udcs_controller.auth.models import User
from udcs_controller.auth.permissions import Role
from udcs_controller.auth.schemas import MIN_PASSWORD_LENGTH
from udcs_controller.auth.service import create_user
from udcs_controller.config import Settings
from udcs_controller.core.request_context import Now
from udcs_controller.database.session import DbSession
from udcs_shared.urls import is_loopback_host

logger = logging.getLogger("udcs.controller.setup")
router = APIRouter(tags=["setup"])
# One first-admin attempt at a time (the controller runs one worker): the pending check and
# the insert must not interleave, or two concurrent valid requests would make two admins.
_SETUP_LOCK = threading.Lock()


class SetupStatus(BaseModel):
    pending: bool


class FirstAdminIn(BaseModel):
    code: str = Field(min_length=1, max_length=64)
    username: str = Field(min_length=1, max_length=64)
    display_name: str = Field(min_length=1, max_length=200)
    password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=256)


class FirstAdminOut(BaseModel):
    username: str


def _stored_hash(settings: Settings) -> str | None:
    if not settings.setup_hash_file:
        return None
    try:
        value = Path(settings.setup_hash_file).read_text(encoding="ascii").strip().lower()
    except OSError:
        return None
    return value or None


def setup_pending(db: Session, settings: Settings) -> bool:
    if _stored_hash(settings) is None:
        return False
    return db.scalar(select(User.id).limit(1)) is None


def _not_found() -> HTTPException:
    return HTTPException(status.HTTP_404_NOT_FOUND, detail="Not Found")


def _loopback_peer(request: Request) -> bool:
    return request.client is not None and is_loopback_host(request.client.host)


def _normalise(code: str) -> str:
    return code.strip().upper().replace("-", "").replace(" ", "")


@router.get("/setup/status", response_model=SetupStatus)
def setup_status(request: Request, db: DbSession) -> SetupStatus:
    if not _loopback_peer(request):
        raise _not_found()
    return SetupStatus(pending=setup_pending(db, request.app.state.settings))


@router.post(
    "/setup/first-admin", response_model=FirstAdminOut, status_code=status.HTTP_201_CREATED
)
def first_admin(body: FirstAdminIn, request: Request, db: DbSession, now: Now) -> FirstAdminOut:
    settings: Settings = request.app.state.settings
    if not _loopback_peer(request) or not setup_pending(db, settings):
        raise _not_found()
    if not request.app.state.login_limiter.allow(f"setup|{request.client.host}"):
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            detail="too many setup attempts; try again later",
            headers={"Retry-After": "60"},
        )
    with _SETUP_LOCK:
        return _claim(body, request, db, now, settings)


def _claim(
    body: FirstAdminIn, request: Request, db: Session, now, settings: Settings
) -> FirstAdminOut:
    if not setup_pending(db, settings):  # re-checked under the lock
        raise _not_found()
    given = hashlib.sha256(_normalise(body.code).encode("utf-8")).hexdigest()
    if not hmac.compare_digest(given, _stored_hash(settings) or ""):
        record_event(
            db, request, now=now, actor_type=ActorType.ANONYMOUS, action="setup.code_rejected"
        )
        db.commit()
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail="setup code is wrong")

    user = create_user(
        db,
        username=body.username,
        display_name=body.display_name,
        password=body.password,
        role=Role.ADMIN,
    )
    record_event(
        db,
        request,
        now=now,
        actor_type=ActorType.SYSTEM,
        action="setup.first_admin",
        target_type="user",
        target_id=str(user.id),
    )
    db.commit()
    for name in (settings.setup_hash_file, settings.setup_code_file):
        if not name:
            continue
        try:
            Path(name).unlink(missing_ok=True)
        except OSError:
            # Setup stays closed anyway: a user now exists.
            logger.warning("could not delete setup file %s", name, exc_info=True)
    return FirstAdminOut(username=user.username)

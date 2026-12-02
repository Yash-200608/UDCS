"""Console pages (W4): placeholder router, filled in by the access work package."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from udcs_console.routes.admin import require_admin

router = APIRouter(dependencies=[Depends(require_admin)])

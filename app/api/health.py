"""Health and environment readiness endpoint."""

import shutil
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db.session import get_db

router = APIRouter(tags=["health"])


class HealthResponse(BaseModel):
    """System readiness and target scope status."""

    status: str
    app_name: str
    version: str
    database: str
    nmap_available: bool
    nmap_resolved_path: str | None
    allowed_cidrs: list[str]
    allow_private_only: bool
    unrestricted_targets: bool


def _resolve_nmap_binary(configured_path: str) -> str | None:
    """Resolve the configured Nmap binary without invoking it."""
    path_obj = Path(configured_path)
    if path_obj.is_file():
        return str(path_obj)
    return shutil.which(configured_path)


@router.get("/health", response_model=HealthResponse)
def health_check(db: Annotated[Session, Depends(get_db)]) -> HealthResponse:
    """Verify database connectivity and inspect scanner readiness."""
    db.execute(text("SELECT 1"))
    settings = get_settings()
    resolved_nmap = _resolve_nmap_binary(settings.nmap_path)
    cidrs = settings.allowed_cidr_list

    return HealthResponse(
        status="ok",
        app_name=settings.app_name,
        version=settings.app_version,
        database="connected",
        nmap_available=resolved_nmap is not None,
        nmap_resolved_path=resolved_nmap,
        allowed_cidrs=cidrs,
        allow_private_only=settings.allow_private_only,
        unrestricted_targets=not cidrs and not settings.allow_private_only,
    )

# Copyright (c) 2026 Vinam Pal. All Rights Reserved.
"""FastAPI application entrypoint for NetTrace."""

import inspect
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.api.assets import router as assets_router
from app.api.feeds import router as feeds_router
from app.api.findings import router as findings_router
from app.api.health import router as health_router
from app.api.reports import router as reports_router
from app.api.scans import router as scans_router
from app.config import get_settings
from app.core.exceptions import NetTraceError, ScopeViolationError
from app.db.session import dispose_db, get_session_factory, init_db
from app.services.pipeline import recover_interrupted_scans

WEB_DIR = Path(__file__).resolve().parent / "web"
templates = Jinja2Templates(directory=str(WEB_DIR / "templates"))


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Initialize runtime directories and SQLite schema on startup."""
    settings = get_settings()
    settings.ensure_directories()
    init_db()
    with get_session_factory()() as db:
        recover_interrupted_scans(db)
    try:
        yield
    finally:
        dispose_db()


def create_app() -> FastAPI:
    """Construct and configure the FastAPI application instance."""
    settings = get_settings()
    app_kwargs: dict[str, Any] = {
        "title": settings.app_name,
        "version": settings.app_version,
        "description": (
            "Automated Network Attack-Surface Mapping and Multi-Source "
            "Vulnerability Correlation Pipeline (Defensive Lab Assessment)"
        ),
        "lifespan": lifespan,
    }
    if "telemetry" in inspect.signature(FastAPI.__init__).parameters:
        app_kwargs["telemetry"] = {"tracing": False, "metrics": False, "logs": False}

    application = FastAPI(**app_kwargs)

    @application.exception_handler(ScopeViolationError)
    async def scope_violation_handler(
        _request: Request, exc: ScopeViolationError
    ) -> JSONResponse:
        return JSONResponse(status_code=403, content={"detail": str(exc)})

    @application.exception_handler(NetTraceError)
    async def nettrace_error_handler(
        _request: Request, exc: NetTraceError
    ) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    application.mount(
        "/static", StaticFiles(directory=str(WEB_DIR / "static")), name="static"
    )

    for router in (
        health_router,
        scans_router,
        assets_router,
        findings_router,
        feeds_router,
        reports_router,
    ):
        application.include_router(router, prefix="/api/v1")

    @application.get("/dashboard", response_class=HTMLResponse, tags=["ui"])
    def dashboard_ui(request: Request) -> HTMLResponse:
        """Serve the Nessus-style Dark SOC Web GUI."""
        return templates.TemplateResponse(
            request,
            "index.html",
            {"static_version": _static_version(settings.app_version)},
        )

    @application.get("/", tags=["root"])
    def root(request: Request) -> Any:
        """Serve the Web GUI to browsers and API metadata to JSON clients."""
        accept = request.headers.get("accept", "")
        if "text/html" in accept:
            return templates.TemplateResponse(
                request,
                "index.html",
                {"static_version": _static_version(settings.app_version)},
            )
        return {
            "application": settings.app_name,
            "version": settings.app_version,
            "ui": "/dashboard",
            "docs": "/docs",
            "health": "/api/v1/health",
        }

    return application


def _static_version(fallback: str) -> str:
    """Return a cache-busting version string derived from static asset mtimes."""
    static_dir = WEB_DIR / "static"
    mtimes: list[int] = []
    for name in ("styles.css", "app.js"):
        candidate = static_dir / name
        if candidate.is_file():
            mtimes.append(int(candidate.stat().st_mtime))
    return str(max(mtimes)) if mtimes else fallback


app = create_app()

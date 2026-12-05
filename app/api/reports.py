"""REST API endpoints for exporting HTML, PDF, and JSON assessment reports."""

from enum import StrEnum
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from fastapi.responses import HTMLResponse, JSONResponse, Response
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.services.report_generator import (
    build_report_context,
    render_report_html,
    render_report_pdf,
)

router = APIRouter(prefix="/reports", tags=["reports"])


class ReportFormat(StrEnum):
    """Supported executive assessment report formats."""

    HTML = "html"
    PDF = "pdf"
    JSON = "json"


def _export_report(
    db: Session,
    scan_id: int | None,
    fmt: ReportFormat,
    include_history: bool,
) -> Response:
    if fmt == ReportFormat.JSON:
        return JSONResponse(
            content=build_report_context(db, scan_id, include_history=include_history)
        )
    if fmt == ReportFormat.HTML:
        return HTMLResponse(
            content=render_report_html(db, scan_id, include_history=include_history)
        )

    pdf_bytes = render_report_pdf(db, scan_id, include_history=include_history)
    label = f"scan_{scan_id}" if scan_id is not None else "latest"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="nettrace_report_{label}.pdf"'
        },
    )


@router.get("/latest")
def download_latest_report(
    db: Annotated[Session, Depends(get_db)],
    format: Annotated[ReportFormat, Query()] = ReportFormat.HTML,
    include_history: Annotated[bool, Query()] = False,
) -> Response:
    """Export the executive report for the most recent completed scan."""
    return _export_report(db, None, format, include_history)


@router.get("/{scan_id}")
def download_scan_report(
    scan_id: int,
    db: Annotated[Session, Depends(get_db)],
    format: Annotated[ReportFormat, Query()] = ReportFormat.HTML,
    include_history: Annotated[bool, Query()] = False,
) -> Response:
    """Export the executive report for a specific completed scan."""
    return _export_report(db, scan_id, format, include_history)

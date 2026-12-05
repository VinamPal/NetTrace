"""Executive HTML, JSON, and PDF security assessment report generator."""

from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.exceptions import NetTraceError
from app.db.models import (
    Asset,
    Finding,
    HostSnapshot,
    ScanDelta,
    ScanJob,
    ServiceObservation,
    Vulnerability,
)
from app.schemas.scan import ScanJobResponse

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "web" / "templates"


def _jinja_env() -> Environment:
    return Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
    )


def _resolve_target_scan(db: Session, scan_id: int | None) -> ScanJob:
    if scan_id is None:
        scan = db.scalar(
            select(ScanJob)
            .where(ScanJob.status == "completed")
            .order_by(ScanJob.id.desc())
        )
        if scan is None:
            raise NetTraceError("No completed scan is available to generate a report.")
        return scan

    scan = db.get(ScanJob, scan_id)
    if scan is None:
        raise NetTraceError(f"Scan {scan_id} was not found.")
    if scan.status != "completed":
        raise NetTraceError(f"Scan {scan_id} is '{scan.status}' and cannot be exported yet.")
    return scan


def build_report_context(
    db: Session,
    scan_id: int | None = None,
    *,
    include_history: bool = False,
) -> dict[str, Any]:
    """Assemble structured executive summary, attack surface, delta, and findings."""
    scan = _resolve_target_scan(db, scan_id)
    snapshots = db.scalars(
        select(HostSnapshot).where(HostSnapshot.scan_id == scan.id)
    ).all()

    hosts_data: list[dict[str, Any]] = []
    asset_ids: list[int] = []
    ip_by_asset: dict[int, str] = {}
    hosts_up = 0
    open_ports_total = 0

    for snap in snapshots:
        asset = db.get(Asset, snap.asset_id)
        if asset is None:
            continue
        asset_ids.append(asset.id)
        ip_by_asset[asset.id] = asset.ip_address
        is_up = snap.status.lower() == "up"
        if is_up:
            hosts_up += 1
        open_ports_total += snap.open_port_count

        if not is_up:
            continue

        services = db.scalars(
            select(ServiceObservation)
            .where(
                ServiceObservation.snapshot_id == snap.id,
                ServiceObservation.state == "open",
            )
            .order_by(ServiceObservation.port.asc())
        ).all()
        hosts_data.append(
            {
                "ip_address": asset.ip_address,
                "hostname": asset.hostname,
                "status": snap.status.upper(),
                "mac_address": asset.mac_address,
                "mac_vendor": snap.mac_vendor or asset.mac_vendor,
                "device_type": snap.device_type or asset.device_type,
                "os_guess": snap.os_guess or asset.os_family,
                "os_accuracy": snap.os_accuracy,
                "os_vendor": snap.os_vendor,
                "open_port_count": snap.open_port_count,
                "attack_surface_score": snap.attack_surface_score,
                "services": [
                    {
                        "port": s.port,
                        "protocol": s.protocol,
                        "service_name": s.service_name,
                        "product": s.product,
                        "version": s.version,
                        "extrainfo": s.extrainfo,
                        "cpe_23": s.cpe_23,
                    }
                    for s in services
                ],
            }
        )

    hosts_data.sort(key=lambda h: (-h["attack_surface_score"], h["ip_address"]))

    findings_rows: list[Finding] = []
    if asset_ids:
        findings_rows = list(
            db.scalars(
                select(Finding)
                .where(
                    Finding.asset_id.in_(asset_ids),
                    Finding.latest_scan_id == scan.id,
                )
                .order_by(Finding.composite_risk_score.desc(), Finding.id.asc())
            ).all()
        )

    findings_data: list[dict[str, Any]] = []
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    kev_count = 0
    active_count = 0
    remediated_count = 0

    for f in findings_rows:
        vuln = db.get(Vulnerability, f.cve_id)
        is_kev = bool(vuln and vuln.is_kev)
        is_remediated = f.lifecycle_status == "REMEDIATED"
        if is_remediated:
            remediated_count += 1
            if not include_history:
                continue
        else:
            active_count += 1
            if f.risk_tier in severity_counts:
                severity_counts[f.risk_tier] += 1
            if is_kev:
                kev_count += 1

        findings_data.append(
            {
                "ip_address": ip_by_asset.get(f.asset_id, "unknown"),
                "port": f.port,
                "protocol": f.protocol,
                "service_name": f.service_name,
                "cve_id": f.cve_id,
                "risk_tier": f.risk_tier,
                "composite_risk_score": f.composite_risk_score,
                "lifecycle_status": f.lifecycle_status,
                "sources": f.sources_json,
                "remediation_note": f.remediation_note,
                "cvss_v3_score": vuln.cvss_v3_score if vuln else None,
                "epss_score": vuln.epss_score if vuln else None,
                "is_kev": is_kev,
            }
        )

    delta_row = (
        db.scalar(select(ScanDelta).where(ScanDelta.scan_id == scan.id))
        if include_history
        else None
    )

    return {
        "scan": ScanJobResponse.model_validate(scan).model_dump(mode="json"),
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        "include_history": include_history,
        "stats": {
            "hosts_up": hosts_up,
            "open_ports": open_ports_total,
            "active_findings": active_count,
            "remediated_findings": remediated_count if include_history else 0,
            "kev_count": kev_count,
        },
        "severity_counts": severity_counts,
        "hosts": hosts_data,
        "findings": findings_data,
        "delta": delta_row.diff_payload_json if delta_row else None,
    }


def render_report_html(
    db: Session,
    scan_id: int | None = None,
    *,
    include_history: bool = False,
) -> str:
    """Render the executive report to HTML using Jinja2."""
    context = build_report_context(db, scan_id, include_history=include_history)
    template = _jinja_env().get_template("report.html")
    return template.render(**context)


def render_report_pdf(
    db: Session,
    scan_id: int | None = None,
    *,
    include_history: bool = False,
) -> bytes:
    """Render the executive HTML report into PDF bytes (WeasyPrint or xhtml2pdf)."""
    html_content = render_report_html(db, scan_id, include_history=include_history)

    try:
        from weasyprint import HTML  # type: ignore[import-not-found]

        pdf_bytes = HTML(string=html_content).write_pdf()
        if pdf_bytes:
            return bytes(pdf_bytes)
    except Exception:
        # Fallback to pure-Python xhtml2pdf when GTK3/WeasyPrint is unavailable.
        pass

    try:
        from xhtml2pdf import pisa
    except ImportError as exc:
        raise NetTraceError(
            "No PDF rendering backend (weasyprint or xhtml2pdf) is installed."
        ) from exc

    buffer = BytesIO()
    status = pisa.CreatePDF(html_content, dest=buffer, encoding="utf-8")
    if status.err:
        raise NetTraceError(f"PDF generation failed with {status.err} rendering error(s).")
    return buffer.getvalue()

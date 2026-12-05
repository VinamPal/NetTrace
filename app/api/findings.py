"""REST API endpoints for deduplicated findings and Dark SOC dashboard telemetry."""

from collections import Counter
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    Asset,
    Finding,
    HostSnapshot,
    ScanDelta,
    ScanJob,
    ServiceObservation,
    Vulnerability,
)
from app.db.session import get_db
from app.schemas.scan import ScanJobResponse

router = APIRouter(tags=["findings", "dashboard"])


@router.get("/findings")
def list_findings(
    db: Annotated[Session, Depends(get_db)],
    risk_tier: str | None = Query(default=None),
    lifecycle_status: str | None = Query(default=None),
    kev_only: bool = Query(default=False),
    scan_id: int | None = Query(default=None),
    search: str | None = Query(default=None),
    include_archived: bool = Query(default=False),
) -> list[dict[str, Any]]:
    """Query deduplicated vulnerability findings with filtering."""
    stmt = select(Finding).order_by(Finding.composite_risk_score.desc(), Finding.id.desc())
    if not include_archived:
        stmt = stmt.where(Finding.is_archived.is_(False))
    if risk_tier:
        stmt = stmt.where(Finding.risk_tier == risk_tier.upper())
    if lifecycle_status:
        stmt = stmt.where(Finding.lifecycle_status == lifecycle_status.upper())
    if scan_id is not None:
        stmt = stmt.where(Finding.latest_scan_id == scan_id)

    rows = db.scalars(stmt).all()
    term = search.strip().lower() if search else None
    payload: list[dict[str, Any]] = []

    for f in rows:
        asset = db.get(Asset, f.asset_id)
        vuln = db.get(Vulnerability, f.cve_id)
        if kev_only and not (vuln and vuln.is_kev):
            continue

        ip = asset.ip_address if asset else "unknown"
        hostname = asset.hostname if asset else None
        desc = vuln.description if vuln else None

        if term and not any(
            term in (val or "").lower()
            for val in (f.cve_id, ip, hostname, f.service_name, f.cpe_23, desc)
        ):
            continue

        payload.append(
            {
                "id": f.id,
                "asset_id": f.asset_id,
                "ip_address": ip,
                "hostname": hostname,
                "port": f.port,
                "protocol": f.protocol,
                "service_name": f.service_name,
                "cpe_23": f.cpe_23,
                "cve_id": f.cve_id,
                "sources": f.sources_json,
                "match_method": f.match_method,
                "match_confidence": f.match_confidence,
                "composite_risk_score": f.composite_risk_score,
                "risk_tier": f.risk_tier,
                "lifecycle_status": f.lifecycle_status,
                "remediation_note": f.remediation_note,
                "cvss_v3_score": vuln.cvss_v3_score if vuln else None,
                "cvss_vector": vuln.cvss_vector if vuln else None,
                "severity": vuln.severity if vuln else f.risk_tier,
                "cwe_ids": vuln.cwe_ids_json if vuln else [],
                "is_kev": vuln.is_kev if vuln else False,
                "epss_score": vuln.epss_score if vuln else None,
                "epss_percentile": vuln.epss_percentile if vuln else None,
                "description": desc,
                "is_archived": f.is_archived,
                "first_seen_at": f.first_seen_at,
                "last_seen_at": f.last_seen_at,
            }
        )

    return payload


@router.get("/dashboard/summary")
def get_dashboard_summary(
    db: Annotated[Session, Depends(get_db)],
    scan_id: int | None = Query(default=None),
) -> dict[str, Any]:
    """Return aggregated metrics, funnel counts, charts, and headline CVEs for the UI."""
    if scan_id is not None:
        latest_scan = db.scalar(
            select(ScanJob).where(
                ScanJob.id == scan_id,
                ScanJob.status == "completed",
            )
        )
    else:
        latest_scan = db.scalar(
            select(ScanJob)
            .where(ScanJob.status == "completed", ScanJob.is_archived.is_(False))
            .order_by(ScanJob.id.desc())
        )
    total_scans = (
        db.query(ScanJob).filter(ScanJob.is_archived.is_(False)).count()
    )

    assets = db.scalars(select(Asset).where(Asset.is_archived.is_(False))).all()
    all_findings_stmt = select(Finding).where(Finding.is_archived.is_(False))
    if scan_id is not None:
        all_findings_stmt = all_findings_stmt.where(Finding.latest_scan_id == scan_id)
    all_findings = db.scalars(all_findings_stmt).all()

    active_statuses = {"NEW", "PERSISTENT", "REOPENED"}
    active_findings = [f for f in all_findings if f.lifecycle_status in active_statuses]
    remediated_findings = [f for f in all_findings if f.lifecycle_status == "REMEDIATED"]

    severity_counts: Counter[str] = Counter()
    lifecycle_counts: Counter[str] = Counter()
    kev_active = 0
    headline_map: dict[str, dict[str, Any]] = {}

    for f in all_findings:
        lifecycle_counts[f.lifecycle_status] += 1

    for f in active_findings:
        severity_counts[f.risk_tier] += 1
        vuln = db.get(Vulnerability, f.cve_id)
        is_kev = bool(vuln and vuln.is_kev)
        if is_kev:
            kev_active += 1

        entry = headline_map.get(f.cve_id)
        if entry is None:
            headline_map[f.cve_id] = {
                "cve_id": f.cve_id,
                "risk_tier": f.risk_tier,
                "composite_risk_score": f.composite_risk_score,
                "cvss_v3_score": vuln.cvss_v3_score if vuln else None,
                "epss_score": vuln.epss_score if vuln else None,
                "is_kev": is_kev,
                "description": (vuln.description or "")[:180] if vuln else "",
                "affected_hosts": {f.asset_id},
            }
        else:
            entry["affected_hosts"].add(f.asset_id)
            entry["composite_risk_score"] = max(
                entry["composite_risk_score"], f.composite_risk_score
            )

    headline_cves = sorted(
        [
            {
                **item,
                "affected_host_count": len(item["affected_hosts"]),
            }
            for item in headline_map.values()
        ],
        key=lambda x: (-int(x["is_kev"]), -x["composite_risk_score"], x["cve_id"]),
    )[:5]
    for item in headline_cves:
        item.pop("affected_hosts", None)

    os_counts: Counter[str] = Counter()
    port_counts: Counter[str] = Counter()
    service_counts: Counter[str] = Counter()

    hosts_up = 0
    open_ports_total = 0

    if latest_scan is not None:
        snaps = db.scalars(
            select(HostSnapshot).where(HostSnapshot.scan_id == latest_scan.id)
        ).all()
        for snap in snaps:
            if snap.status.lower() == "up":
                hosts_up += 1
            open_ports_total += snap.open_port_count
            os_label = (snap.os_guess or "Unknown").split(" ")[0]
            os_counts[os_label] += 1

        snap_ids = [s.id for s in snaps]
        if snap_ids:
            observations = db.scalars(
                select(ServiceObservation).where(
                    ServiceObservation.snapshot_id.in_(snap_ids),
                    ServiceObservation.state == "open",
                )
            ).all()
            for obs in observations:
                port_counts[f"{obs.port}/{obs.protocol}"] += 1
                svc_label = (
                    f"{obs.product} {obs.version}".strip()
                    if obs.product
                    else (obs.service_name or f"port-{obs.port}")
                )
                service_counts[svc_label] += 1

    latest_delta_row = None
    if latest_scan is not None:
        latest_delta_row = db.scalar(
            select(ScanDelta).where(ScanDelta.scan_id == latest_scan.id)
        )

    summary_json = (latest_scan.summary_json or {}) if latest_scan else {}
    raw_detections = int(summary_json.get("raw_detections", len(active_findings)))
    critical_or_kev = sum(
        1
        for f in active_findings
        if f.risk_tier == "CRITICAL"
        or ((v := db.get(Vulnerability, f.cve_id)) is not None and v.is_kev)
    )

    return {
        "kpis": {
            "hosts_up": hosts_up,
            "total_assets": len(assets),
            "open_ports": open_ports_total,
            "active_findings": len(active_findings),
            "remediated_findings": len(remediated_findings),
            "kev_count": kev_active,
            "total_scans": total_scans,
            "new_ports_delta": latest_delta_row.new_ports_count if latest_delta_row else 0,
            "closed_ports_delta": latest_delta_row.closed_ports_count if latest_delta_row else 0,
            "new_findings_delta": latest_delta_row.new_findings_count if latest_delta_row else 0,
            "remediated_delta": (
                latest_delta_row.remediated_findings_count if latest_delta_row else 0
            ),
        },
        "funnel": {
            "raw_detections": max(raw_detections, len(active_findings)),
            "deduplicated_findings": len(active_findings),
            "critical_or_kev": critical_or_kev,
        },
        "breakdowns": {
            "by_severity": {
                tier: severity_counts.get(tier, 0)
                for tier in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
            },
            "by_os": dict(os_counts.most_common(6)),
            "by_lifecycle": {
                st: lifecycle_counts.get(st, 0)
                for st in ("NEW", "PERSISTENT", "REOPENED", "REMEDIATED")
            },
        },
        "telemetry": {
            "top_ports": [
                {"port": port, "count": cnt} for port, cnt in port_counts.most_common(8)
            ],
            "top_services": [
                {"service": svc, "count": cnt} for svc, cnt in service_counts.most_common(7)
            ],
        },
        "headline_cves": headline_cves,
        "latest_scan": (
            ScanJobResponse.model_validate(latest_scan).model_dump()
            if latest_scan
            else None
        ),
        "latest_delta": latest_delta_row.diff_payload_json if latest_delta_row else None,
    }


@router.post("/findings/{finding_id}/archive")
def archive_finding(finding_id: int, db: Annotated[Session, Depends(get_db)]) -> dict[str, Any]:
    """Archive a single vulnerability finding."""
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail=f"Finding {finding_id} not found.")
    finding.is_archived = True
    db.commit()
    return {"id": finding.id, "is_archived": True}


@router.post("/findings/{finding_id}/unarchive")
def unarchive_finding(finding_id: int, db: Annotated[Session, Depends(get_db)]) -> dict[str, Any]:
    """Restore an archived vulnerability finding."""
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail=f"Finding {finding_id} not found.")
    finding.is_archived = False
    db.commit()
    return {"id": finding.id, "is_archived": False}


@router.delete("/findings/{finding_id}", status_code=204)
def delete_finding(finding_id: int, db: Annotated[Session, Depends(get_db)]) -> None:
    """Delete a single correlated vulnerability finding."""
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail=f"Finding {finding_id} not found.")
    db.delete(finding)
    db.commit()

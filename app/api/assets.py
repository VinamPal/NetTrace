"""REST API endpoints for persistent network assets and attack-surface details."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Asset, Finding, HostSnapshot, ServiceObservation, Vulnerability
from app.db.session import get_db

router = APIRouter(prefix="/assets", tags=["assets"])


@router.get("")
def list_assets(
    db: Annotated[Session, Depends(get_db)],
    search: str | None = Query(default=None),
    include_archived: bool = Query(default=False),
) -> list[dict[str, Any]]:
    """List discovered network assets ordered by latest composite risk score."""
    stmt = select(Asset).order_by(Asset.latest_risk_score.desc(), Asset.ip_address.asc())
    if not include_archived:
        stmt = stmt.where(Asset.is_archived.is_(False))
    assets = db.scalars(stmt).all()

    term = search.strip().lower() if search else None
    results: list[dict[str, Any]] = []

    for asset in assets:
        if term and not any(
            term in (val or "").lower()
            for val in (asset.ip_address, asset.hostname, asset.os_family)
        ):
            continue

        latest_snap = db.scalar(
            select(HostSnapshot)
            .where(HostSnapshot.asset_id == asset.id)
            .order_by(HostSnapshot.id.desc())
        )
        active_findings = db.scalars(
            select(Finding).where(
                Finding.asset_id == asset.id,
                Finding.lifecycle_status.in_(["NEW", "PERSISTENT", "REOPENED"]),
            )
        ).all()

        kev_count = 0
        for finding in active_findings:
            vuln = db.get(Vulnerability, finding.cve_id)
            if vuln and vuln.is_kev:
                kev_count += 1

        results.append(
            {
                "id": asset.id,
                "ip_address": asset.ip_address,
                "hostname": asset.hostname,
                "mac_address": asset.mac_address,
                "mac_vendor": latest_snap.mac_vendor if latest_snap else asset.mac_vendor,
                "device_type": latest_snap.device_type if latest_snap else asset.device_type,
                "os_family": asset.os_family,
                "os_vendor": latest_snap.os_vendor if latest_snap else None,
                "latest_risk_score": asset.latest_risk_score,
                "open_port_count": latest_snap.open_port_count if latest_snap else 0,
                "status": latest_snap.status if latest_snap else "unknown",
                "active_finding_count": len(active_findings),
                "kev_count": kev_count,
                "is_archived": asset.is_archived,
                "first_seen_at": asset.first_seen_at,
                "last_seen_at": asset.last_seen_at,
            }
        )

    return results


@router.get("/{asset_id}")
def get_asset_detail(
    asset_id: int,
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    """Return latest observed ports/services and correlated findings for an asset."""
    asset = db.get(Asset, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail=f"Asset {asset_id} not found.")

    latest_snap = db.scalar(
        select(HostSnapshot)
        .where(HostSnapshot.asset_id == asset.id)
        .order_by(HostSnapshot.id.desc())
    )
    services: list[dict[str, Any]] = []
    if latest_snap is not None:
        obs = db.scalars(
            select(ServiceObservation)
            .where(ServiceObservation.snapshot_id == latest_snap.id)
            .order_by(ServiceObservation.port.asc())
        ).all()
        services = [
            {
                "port": s.port,
                "protocol": s.protocol,
                "state": s.state,
                "service_name": s.service_name,
                "product": s.product,
                "version": s.version,
                "extrainfo": s.extrainfo,
                "cpe_23": s.cpe_23,
                "nse_metadata": s.nse_metadata_json or {},
            }
            for s in obs
        ]

    findings = db.scalars(
        select(Finding)
        .where(Finding.asset_id == asset.id)
        .order_by(Finding.composite_risk_score.desc())
    ).all()
    finding_rows: list[dict[str, Any]] = []
    for f in findings:
        vuln = db.get(Vulnerability, f.cve_id)
        finding_rows.append(
            {
                "id": f.id,
                "cve_id": f.cve_id,
                "port": f.port,
                "protocol": f.protocol,
                "service_name": f.service_name,
                "composite_risk_score": f.composite_risk_score,
                "risk_tier": f.risk_tier,
                "lifecycle_status": f.lifecycle_status,
                "sources": f.sources_json,
                "match_method": f.match_method,
                "remediation_note": f.remediation_note,
                "cvss_v3_score": vuln.cvss_v3_score if vuln else None,
                "is_kev": vuln.is_kev if vuln else False,
                "epss_score": vuln.epss_score if vuln else None,
                "description": vuln.description if vuln else None,
            }
        )

    return {
        "asset": {
            "id": asset.id,
            "ip_address": asset.ip_address,
            "hostname": asset.hostname,
            "mac_address": asset.mac_address,
            "mac_vendor": latest_snap.mac_vendor if latest_snap else asset.mac_vendor,
            "device_type": latest_snap.device_type if latest_snap else asset.device_type,
            "os_family": asset.os_family,
            "os_vendor": latest_snap.os_vendor if latest_snap else None,
            "os_accuracy": latest_snap.os_accuracy if latest_snap else None,
            "latest_risk_score": asset.latest_risk_score,
            "first_seen_at": asset.first_seen_at,
            "last_seen_at": asset.last_seen_at,
        },
        "services": services,
        "findings": finding_rows,
    }


@router.delete("")
def clear_all_assets(db: Annotated[Session, Depends(get_db)]) -> dict[str, Any]:
    """Delete all discovered assets from the attack-surface inventory."""
    assets = db.scalars(select(Asset)).all()
    count = len(assets)
    for asset in assets:
        db.delete(asset)
    db.commit()
    return {"status": "cleared", "deleted_assets": count}


@router.post("/{asset_id}/archive")
def archive_asset(asset_id: int, db: Annotated[Session, Depends(get_db)]) -> dict[str, Any]:
    """Archive an asset from the active attack-surface inventory."""
    asset = db.get(Asset, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail=f"Asset {asset_id} not found.")
    asset.is_archived = True
    db.commit()
    return {"id": asset.id, "is_archived": True}


@router.post("/{asset_id}/unarchive")
def unarchive_asset(asset_id: int, db: Annotated[Session, Depends(get_db)]) -> dict[str, Any]:
    """Restore an archived asset to the active attack-surface inventory."""
    asset = db.get(Asset, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail=f"Asset {asset_id} not found.")
    asset.is_archived = False
    db.commit()
    return {"id": asset.id, "is_archived": False}


@router.delete("/{asset_id}", status_code=204)
def delete_asset(asset_id: int, db: Annotated[Session, Depends(get_db)]) -> None:
    """Delete a single asset along with its snapshots, services, and findings."""
    asset = db.get(Asset, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail=f"Asset {asset_id} not found.")
    db.delete(asset)
    db.commit()

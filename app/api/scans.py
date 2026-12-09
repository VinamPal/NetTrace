"""REST API endpoints for launching, uploading, inspecting, and comparing scans."""

from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    UploadFile,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.correlation.delta_engine import (
    _load_scan_surface,
    resolve_baseline_scan,
)
from app.db.models import (
    Asset,
    Finding,
    HostSnapshot,
    ScanDelta,
    ScanJob,
    ServiceObservation,
)
from app.db.session import get_db, get_session_factory
from app.schemas.finding import FindingDeltaItem, PortDeltaItem, ScanDeltaSummary
from app.schemas.scan import ScanCreateRequest, ScanJobResponse
from app.services.pipeline import (
    create_live_scan_job,
    execute_live_scan_job,
    ingest_scan_file,
    request_scan_stop,
    wait_scan_worker_exit,
)

router = APIRouter(prefix="/scans", tags=["scans"])


@router.get("", response_model=list[ScanJobResponse])
def list_scans(
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=50, ge=1, le=200),
    include_archived: bool = Query(default=False),
) -> list[ScanJob]:
    """List scan jobs ordered from newest to oldest."""
    stmt = select(ScanJob)
    if not include_archived:
        stmt = stmt.where(ScanJob.is_archived.is_(False))
    stmt = stmt.order_by(ScanJob.id.desc()).limit(limit)
    return list(db.scalars(stmt).all())


@router.post("", response_model=ScanJobResponse, status_code=202)
def launch_live_scan(
    request: ScanCreateRequest,
    background_tasks: BackgroundTasks,
    db: Annotated[Session, Depends(get_db)],
) -> ScanJob:
    """Validate defensive scope and queue a background Nmap scan."""
    settings = get_settings()
    job = create_live_scan_job(db=db, request=request, settings=settings)
    allow_remote = False if settings.offline_mode else request.allow_remote_intel
    background_tasks.add_task(
        execute_live_scan_job,
        job.id,
        settings,
        allow_remote,
        get_session_factory(),
    )
    return job


@router.post("/upload", response_model=ScanJobResponse, status_code=201)
async def upload_scan_artifact(
    db: Annotated[Session, Depends(get_db)],
    file: Annotated[UploadFile, File(...)],
    name: Annotated[str, Form(...)],
    baseline_scan_id: Annotated[int | None, Form()] = None,
    allow_remote_intel: Annotated[bool, Form()] = False,
) -> ScanJob:
    """Ingest an Nmap XML or normalized JSON file into the correlation pipeline."""
    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded scan file is empty.")

    settings = get_settings()
    return ingest_scan_file(
        db=db,
        name=name,
        raw_bytes=raw_bytes,
        filename=file.filename or "scan.xml",
        baseline_scan_id=baseline_scan_id,
        allow_remote_intel=allow_remote_intel,
        settings=settings,
    )


@router.get("/{scan_id}")
def get_scan_detail(
    scan_id: int,
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    """Return full scan metadata along with discovered host snapshots and services."""
    job = db.get(ScanJob, scan_id)
    if job is None:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found.")

    snapshots = db.scalars(
        select(HostSnapshot).where(HostSnapshot.scan_id == scan_id)
    ).all()
    hosts_payload: list[dict[str, Any]] = []
    for snap in snapshots:
        asset = db.get(Asset, snap.asset_id)
        services = db.scalars(
            select(ServiceObservation)
            .where(ServiceObservation.snapshot_id == snap.id)
            .order_by(ServiceObservation.port.asc())
        ).all()
        hosts_payload.append(
            {
                "asset_id": snap.asset_id,
                "ip_address": asset.ip_address if asset else "unknown",
                "hostname": asset.hostname if asset else None,
                "status": snap.status,
                "os_guess": snap.os_guess,
                "os_accuracy": snap.os_accuracy,
                "open_port_count": snap.open_port_count,
                "attack_surface_score": snap.attack_surface_score,
                "services": [
                    {
                        "port": s.port,
                        "protocol": s.protocol,
                        "state": s.state,
                        "service_name": s.service_name,
                        "product": s.product,
                        "version": s.version,
                        "cpe_23": s.cpe_23,
                        "nse_metadata": s.nse_metadata_json or {},
                    }
                    for s in services
                ],
            }
        )

    return {
        "scan": ScanJobResponse.model_validate(job).model_dump(),
        "hosts": hosts_payload,
    }


@router.get("/{scan_id}/delta", response_model=ScanDeltaSummary)
def get_scan_delta(
    scan_id: int,
    db: Annotated[Session, Depends(get_db)],
    baseline_scan_id: int | None = Query(default=None),
) -> ScanDeltaSummary:
    """Return host, port, and finding changes relative to a baseline scan."""
    current = db.get(ScanJob, scan_id)
    if current is None:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found.")
    if current.status != "completed":
        raise HTTPException(
            status_code=400, detail=f"Scan {scan_id} is '{current.status}', not completed."
        )

    baseline = resolve_baseline_scan(db, scan_id, baseline_scan_id)
    if baseline is None:
        raise HTTPException(
            status_code=404, detail="No completed baseline scan available for comparison."
        )

    stored = db.scalar(
        select(ScanDelta).where(
            ScanDelta.scan_id == scan_id,
            ScanDelta.baseline_scan_id == baseline.id,
        )
    )
    if stored is not None and stored.diff_payload_json:
        return ScanDeltaSummary.model_validate(stored.diff_payload_json)

    # Dynamic on-demand comparison between any two completed scans.
    base_hosts, base_ports = _load_scan_surface(db, baseline.id)
    curr_hosts, curr_ports = _load_scan_surface(db, current.id)
    base_ips = set(base_hosts.values())
    curr_ips = set(curr_hosts.values())

    new_hosts = sorted(curr_ips - base_ips)
    removed_hosts = sorted(base_ips - curr_ips)
    new_ports = [
        PortDeltaItem(ip_address=ip, port=port, protocol=proto, service_name=svc)
        for (ip, port, proto), svc in sorted(curr_ports.items())
        if (ip, port, proto) not in base_ports
    ]
    closed_ports = [
        PortDeltaItem(ip_address=ip, port=port, protocol=proto, service_name=svc)
        for (ip, port, proto), svc in sorted(base_ports.items())
        if (ip, port, proto) not in curr_ports
    ]

    findings = db.scalars(
        select(Finding).where(Finding.latest_scan_id == current.id)
    ).all()
    new_f: list[FindingDeltaItem] = []
    pers_f: list[FindingDeltaItem] = []
    rem_f: list[FindingDeltaItem] = []
    reop_f: list[FindingDeltaItem] = []

    for f in findings:
        asset = db.get(Asset, f.asset_id)
        item = FindingDeltaItem(
            ip_address=asset.ip_address if asset else "unknown",
            port=f.port,
            protocol=f.protocol,
            cve_id=f.cve_id,
            risk_tier=f.risk_tier,
            composite_risk_score=f.composite_risk_score,
        )
        if f.lifecycle_status == "NEW":
            new_f.append(item)
        elif f.lifecycle_status == "REOPENED":
            reop_f.append(item)
        elif f.lifecycle_status == "REMEDIATED":
            rem_f.append(item)
        else:
            pers_f.append(item)

    return ScanDeltaSummary(
        scan_id=current.id,
        baseline_scan_id=baseline.id,
        new_hosts=new_hosts,
        removed_hosts=removed_hosts,
        new_ports=new_ports,
        closed_ports=closed_ports,
        new_findings=new_f,
        persistent_findings=pers_f,
        remediated_findings=rem_f,
        reopened_findings=reop_f,
    )


def _cleanup_orphaned_assets_and_scores(db: Session) -> None:
    """Remove assets with no remaining snapshots and sync remaining risk scores."""
    remaining_asset_ids = select(HostSnapshot.asset_id).distinct()
    orphans = db.scalars(
        select(Asset).where(Asset.id.not_in(remaining_asset_ids))
    ).all()
    for orphan in orphans:
        db.delete(orphan)
    db.flush()

    surviving = db.scalars(select(Asset)).all()
    for asset in surviving:
        latest_snap = db.scalar(
            select(HostSnapshot)
            .where(HostSnapshot.asset_id == asset.id)
            .order_by(HostSnapshot.id.desc())
        )
        if latest_snap is not None:
            asset.latest_risk_score = latest_snap.attack_surface_score


@router.delete("")
def clear_all_scans(db: Annotated[Session, Depends(get_db)]) -> dict[str, Any]:
    """Delete all scan history, snapshots, assets, findings, and deltas."""
    running = db.scalar(select(ScanJob).where(ScanJob.status == "running"))
    if running is not None:
        raise HTTPException(
            status_code=409,
            detail=f"Cannot clear scan data while Scan #{running.id} is actively running.",
        )

    deleted_scans = db.query(ScanJob).count()
    db.query(Finding).delete()
    db.query(ScanDelta).delete()
    db.query(ServiceObservation).delete()
    db.query(HostSnapshot).delete()
    db.query(Asset).delete()
    db.query(ScanJob).update({ScanJob.baseline_scan_id: None})
    db.query(ScanJob).delete()
    db.commit()
    return {"status": "cleared", "deleted_scans": deleted_scans}


@router.post("/{scan_id}/stop", response_model=ScanJobResponse)
def stop_scan(scan_id: int, db: Annotated[Session, Depends(get_db)]) -> ScanJob:
    """Terminate an active or queued scan job cleanly."""
    job = db.get(ScanJob, scan_id)
    if job is None:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found.")
    if job.status in ("completed", "failed"):
        raise HTTPException(
            status_code=409,
            detail=f"Scan #{scan_id} is already {job.status} and cannot be stopped.",
        )
    if job.status == "stopped":
        return job

    request_scan_stop(scan_id)
    wait_scan_worker_exit(scan_id, timeout=0.4)
    job.status = "stopped"
    job.status_message = "Stopped by user (resumable)"
    job.error_message = None
    job.completed_at = job.completed_at or datetime.now(UTC)
    db.commit()
    db.refresh(job)
    return job


@router.post("/{scan_id}/resume", response_model=ScanJobResponse, status_code=202)
def resume_scan(
    scan_id: int,
    background_tasks: BackgroundTasks,
    db: Annotated[Session, Depends(get_db)],
) -> ScanJob:
    """Resume a stopped or interrupted live scan from its saved stage checkpoint."""
    wait_scan_worker_exit(scan_id, timeout=2.0)
    job = db.get(ScanJob, scan_id)
    if job is None:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found.")
    if job.source_type != "live_nmap":
        raise HTTPException(
            status_code=409,
            detail="Only live scans can be resumed from stage checkpoints.",
        )
    if job.status in ("pending", "running"):
        raise HTTPException(
            status_code=409,
            detail=f"Scan #{scan_id} is already {job.status}.",
        )
    if job.status == "completed":
        raise HTTPException(
            status_code=409,
            detail=f"Scan #{scan_id} is already completed.",
        )

    settings = get_settings()
    cp = job.checkpoint_json or {}
    saved_stage = cp.get("stage") or "discovery"
    allow_remote = (
        False
        if settings.offline_mode
        else bool(cp.get("allow_remote_intel", True))
    )

    job.status = "pending"
    job.error_message = None
    job.completed_at = None
    job.status_message = f"Resuming from stage: {saved_stage}"
    db.commit()
    db.refresh(job)

    background_tasks.add_task(
        execute_live_scan_job,
        job.id,
        settings,
        allow_remote,
        get_session_factory(),
    )
    return job


@router.post("/{scan_id}/archive", response_model=ScanJobResponse)
def archive_scan(scan_id: int, db: Annotated[Session, Depends(get_db)]) -> ScanJob:
    """Archive a scan job so it stays hidden from active history and reports."""
    job = db.get(ScanJob, scan_id)
    if job is None:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found.")
    job.is_archived = True
    db.commit()
    db.refresh(job)
    return job


@router.post("/{scan_id}/unarchive", response_model=ScanJobResponse)
def unarchive_scan(scan_id: int, db: Annotated[Session, Depends(get_db)]) -> ScanJob:
    """Restore an archived scan job back to active history and reports."""
    job = db.get(ScanJob, scan_id)
    if job is None:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found.")
    job.is_archived = False
    db.commit()
    db.refresh(job)
    return job


@router.delete("/{scan_id}", status_code=204)
def delete_scan(scan_id: int, db: Annotated[Session, Depends(get_db)]) -> None:
    """Delete a scan job, its snapshots/deltas, and orphaned assets."""
    job = db.get(ScanJob, scan_id)
    if job is None:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found.")
    if job.status == "running":
        raise HTTPException(
            status_code=409,
            detail=f"Cannot delete Scan #{scan_id} while it is actively running. Stop it first.",
        )
    if job.status == "pending":
        request_scan_stop(scan_id)

    # Preserve findings still observed in later scans before deleting an older scan.
    reassigned = db.scalars(
        select(Finding).where(
            Finding.first_scan_id == scan_id,
            Finding.latest_scan_id != scan_id,
        )
    ).all()
    for finding in reassigned:
        finding.first_scan_id = finding.latest_scan_id

    db.delete(job)
    db.flush()
    _cleanup_orphaned_assets_and_scores(db)
    db.commit()

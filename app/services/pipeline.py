"""End-to-end orchestration pipeline: Scan -> Parse -> Correlate -> Persist -> Delta."""

import ipaddress
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings, get_settings
from app.core.exceptions import NetTraceError, ScanCancelledError, ScopeViolationError
from app.core.scope_guard import validate_target_spec
from app.correlation.correlator import correlate_scan
from app.correlation.delta_engine import (
    compute_and_store_scan_delta,
    reconcile_findings_lifecycle,
    resolve_baseline_scan,
)
from app.db.models import Asset, HostSnapshot, ScanJob, ServiceObservation
from app.db.session import get_session_factory
from app.intel.feed_manager import FeedManager
from app.scanner.nmap_parser import parse_nmap_xml, parse_scan_json
from app.scanner.nmap_runner import run_nmap_scan, terminate_nmap_process
from app.scanner.profiles import get_profile_spec
from app.schemas.asset import ParsedScanResult
from app.schemas.finding import FindingLifecycle
from app.schemas.scan import ScanCreateRequest


def _validate_uploaded_hosts_scope(parsed: ParsedScanResult, settings: Settings) -> str:
    """Ensure uploaded scan targets remain inside private/lab space."""
    if not parsed.hosts:
        return "uploaded_empty"

    ips = [h.ip_address for h in parsed.hosts]
    if settings.allow_private_only:
        for ip_str in ips:
            try:
                ip_obj = ipaddress.ip_address(ip_str)
            except ValueError as exc:
                raise ScopeViolationError(f"Invalid IP '{ip_str}' in uploaded scan.") from exc
            if not (ip_obj.is_private or ip_obj.is_loopback):
                raise ScopeViolationError(
                    f"Uploaded scan target '{ip_str}' is outside private/loopback space."
                )
    return ", ".join(ips)


def create_live_scan_job(
    db: Session,
    request: ScanCreateRequest,
    settings: Settings | None = None,
) -> ScanJob:
    """Validate defensive scope/profile and create a pending live ScanJob."""
    cfg = settings or get_settings()
    validate_target_spec(
        target_spec=request.target_spec,
        allowed_cidrs=cfg.allowed_cidr_list,
        allow_private_only=cfg.allow_private_only,
        max_scan_hosts=cfg.max_scan_hosts,
    )
    get_profile_spec(request.profile)

    if request.baseline_scan_id is not None:
        baseline = db.get(ScanJob, request.baseline_scan_id)
        if baseline is None:
            raise NetTraceError(f"Baseline scan {request.baseline_scan_id} not found.")
        if baseline.status != "completed":
            raise NetTraceError(
                f"Baseline scan {request.baseline_scan_id} must be completed before use."
            )

    job = ScanJob(
        name=request.name.strip(),
        target_spec=request.target_spec.strip(),
        source_type="live_nmap",
        profile=request.profile.value,
        baseline_scan_id=request.baseline_scan_id,
        status="pending",
        progress_percent=0,
        status_message="Queued for execution",
    )
    db.add(job)
    db.commit()
    db.refresh(job)
    return job


def _ingest_parsed_result(
    db: Session,
    job: ScanJob,
    parsed: ParsedScanResult,
    settings: Settings,
    allow_remote_intel: bool = True,
) -> ScanJob:
    """Correlate parsed hosts/services and persist snapshots, findings, and deltas."""
    now = datetime.now(UTC)

    with FeedManager(db=db, settings=settings) as fm:
        correlation = correlate_scan(parsed, fm, allow_remote=allow_remote_intel)

    scanned_assets_by_ip: dict[str, Asset] = {}
    total_open_ports = 0
    hosts_up = 0

    for host in parsed.hosts:
        if host.status.lower() == "up":
            hosts_up += 1
        host_score = correlation.host_scores.get(host.ip_address, 0.0)

        asset = db.scalar(select(Asset).where(Asset.ip_address == host.ip_address))
        if asset is None:
            asset = Asset(
                ip_address=host.ip_address,
                hostname=host.hostname,
                mac_address=host.mac_address,
                mac_vendor=host.mac_vendor,
                device_type=host.device_type,
                os_family=host.os_guess,
                first_seen_at=now,
                last_seen_at=now,
                latest_risk_score=host_score,
            )
            db.add(asset)
            db.flush()
        else:
            if host.hostname:
                asset.hostname = host.hostname
            if host.mac_address:
                asset.mac_address = host.mac_address
            if host.mac_vendor:
                asset.mac_vendor = host.mac_vendor
            if host.device_type:
                asset.device_type = host.device_type
            if host.os_guess:
                asset.os_family = host.os_guess
            asset.last_seen_at = now
            asset.latest_risk_score = host_score

        scanned_assets_by_ip[host.ip_address] = asset

        open_ports = sum(1 for svc in host.services if svc.state.lower() == "open")
        total_open_ports += open_ports

        snapshot = HostSnapshot(
            scan_id=job.id,
            asset_id=asset.id,
            status=host.status,
            os_guess=host.os_guess,
            os_accuracy=host.os_accuracy,
            os_vendor=host.os_vendor,
            device_type=host.device_type,
            mac_vendor=host.mac_vendor,
            open_port_count=open_ports,
            attack_surface_score=host_score,
        )
        db.add(snapshot)
        db.flush()

        for svc in host.services:
            db.add(
                ServiceObservation(
                    snapshot_id=snapshot.id,
                    asset_id=asset.id,
                    port=svc.port,
                    protocol=svc.protocol.lower(),
                    state=svc.state.lower(),
                    service_name=svc.service_name,
                    product=svc.product,
                    version=svc.version,
                    extrainfo=svc.extrainfo,
                    cpe_23=svc.cpe_23,
                    nse_metadata_json=svc.nse_scripts or None,
                )
            )

    db.commit()

    lifecycle_buckets = reconcile_findings_lifecycle(
        db=db,
        current_scan=job,
        correlated_findings=correlation.deduplicated_findings,
        scanned_assets_by_ip=scanned_assets_by_ip,
    )

    baseline = resolve_baseline_scan(db, job.id, job.baseline_scan_id)
    delta_summary = None
    if baseline is not None:
        job.baseline_scan_id = baseline.id
        delta_summary = compute_and_store_scan_delta(db, job, baseline, lifecycle_buckets)

    summary: dict[str, Any] = {
        "scanner_version": parsed.scanner_version,
        "elapsed_seconds": parsed.elapsed_seconds,
        "hosts_total": len(parsed.hosts),
        "hosts_up": hosts_up,
        "open_ports": total_open_ports,
        "raw_detections": correlation.raw_detection_count,
        "deduplicated_findings": len(correlation.deduplicated_findings),
        "critical_or_kev": correlation.critical_or_kev_count,
        "new_findings": len(lifecycle_buckets[FindingLifecycle.NEW]),
        "persistent_findings": len(lifecycle_buckets[FindingLifecycle.PERSISTENT]),
        "reopened_findings": len(lifecycle_buckets[FindingLifecycle.REOPENED]),
        "remediated_findings": len(lifecycle_buckets[FindingLifecycle.REMEDIATED]),
        "baseline_scan_id": baseline.id if baseline else None,
        "new_ports": len(delta_summary.new_ports) if delta_summary else 0,
        "closed_ports": len(delta_summary.closed_ports) if delta_summary else 0,
    }

    job.summary_json = summary
    job.status = "completed"
    job.progress_percent = 100
    job.status_message = "Completed"
    job.completed_at = datetime.now(UTC)
    db.commit()
    db.refresh(job)
    return job


def _update_scan_progress(db: Session, job: ScanJob, percent: int, message: str) -> None:
    """Persist throttled scan progress percentage and phase message."""
    clamped = max(0, min(100, int(percent)))
    trimmed = message.strip()[:250]
    if job.progress_percent == clamped and job.status_message == trimmed:
        return
    job.progress_percent = clamped
    job.status_message = trimmed
    db.commit()


def recover_interrupted_scans(db: Session) -> int:
    """Mark stale pending/running scans as failed after an unexpected server restart."""
    stale = db.scalars(
        select(ScanJob).where(ScanJob.status.in_(["pending", "running"]))
    ).all()
    if not stale:
        return 0
    now = datetime.now(UTC)
    for job in stale:
        job.status = "failed"
        job.status_message = "Interrupted by server restart"
        job.error_message = job.error_message or "Interrupted by server restart."
        job.completed_at = now
    db.commit()
    return len(stale)


@dataclass
class _ScanControl:
    cancel_event: threading.Event = field(default_factory=threading.Event)
    proc: Any = None


_SCAN_CONTROLS: dict[int, _ScanControl] = {}
_SCAN_CONTROLS_LOCK = threading.Lock()


def _acquire_scan_control(scan_id: int) -> _ScanControl:
    with _SCAN_CONTROLS_LOCK:
        ctrl = _SCAN_CONTROLS.get(scan_id)
        if ctrl is None:
            ctrl = _ScanControl()
            _SCAN_CONTROLS[scan_id] = ctrl
        return ctrl


def _attach_scan_process(scan_id: int, proc: Any) -> None:
    should_terminate = False
    with _SCAN_CONTROLS_LOCK:
        ctrl = _SCAN_CONTROLS.get(scan_id)
        if ctrl is not None:
            ctrl.proc = proc
            should_terminate = ctrl.cancel_event.is_set()
    if should_terminate:
        terminate_nmap_process(proc)


def _release_scan_control(scan_id: int) -> None:
    with _SCAN_CONTROLS_LOCK:
        _SCAN_CONTROLS.pop(scan_id, None)


def request_scan_stop(scan_id: int) -> bool:
    """Signal an active scan job to cancel and terminate its Nmap process."""
    proc = None
    had_control = False
    with _SCAN_CONTROLS_LOCK:
        ctrl = _SCAN_CONTROLS.get(scan_id)
        if ctrl is not None:
            ctrl.cancel_event.set()
            proc = ctrl.proc
            had_control = True
    if proc is not None:
        terminate_nmap_process(proc)
    return had_control


def _mark_scan_stopped(db: Session, scan_id: int) -> ScanJob | None:
    stopped_job = db.get(ScanJob, scan_id)
    if stopped_job is None:
        return None
    stopped_job.status = "stopped"
    stopped_job.status_message = "Stopped by user"
    stopped_job.error_message = None
    stopped_job.completed_at = stopped_job.completed_at or datetime.now(UTC)
    db.commit()
    db.refresh(stopped_job)
    return stopped_job


def execute_live_scan_job(
    scan_id: int,
    settings: Settings | None = None,
    allow_remote_intel: bool = True,
    session_factory: sessionmaker[Session] | None = None,
) -> ScanJob | None:
    """Execute a pending live Nmap scan job inside its own DB session."""
    cfg = settings or get_settings()
    factory = session_factory or get_session_factory()
    ctrl = _acquire_scan_control(scan_id)

    try:
        with factory() as db:
            job = db.get(ScanJob, scan_id)
            if job is None:
                return None

            if job.status == "stopped" or ctrl.cancel_event.is_set():
                ctrl.cancel_event.set()
                return _mark_scan_stopped(db, scan_id)

            job.status = "running"
            job.progress_percent = 5
            job.status_message = "Validating target scope"
            job.error_message = None
            db.commit()

            last_reported = {"pct": 5}

            def _on_progress(pct: int, msg: str) -> None:
                if ctrl.cancel_event.is_set():
                    return
                if (
                    pct >= last_reported["pct"] + 2
                    or pct in (10, 85)
                    or msg != job.status_message
                ):
                    last_reported["pct"] = pct
                    _update_scan_progress(db, job, pct, msg)

            try:
                scope = validate_target_spec(
                    target_spec=job.target_spec,
                    allowed_cidrs=cfg.allowed_cidr_list,
                    allow_private_only=cfg.allow_private_only,
                    max_scan_hosts=cfg.max_scan_hosts,
                )
                if ctrl.cancel_event.is_set():
                    raise ScanCancelledError("Scan stopped by user.")

                _update_scan_progress(db, job, 10, f"Launching Nmap ({job.profile})")
                exec_res = run_nmap_scan(
                    scope=scope,
                    profile=job.profile,
                    settings=cfg,
                    progress_callback=_on_progress,
                    cancel_event=ctrl.cancel_event,
                    on_process_start=lambda proc: _attach_scan_process(scan_id, proc),
                )
                if ctrl.cancel_event.is_set():
                    raise ScanCancelledError("Scan stopped by user.")

                _update_scan_progress(db, job, 88, "Parsing Nmap XML output")
                parsed = parse_nmap_xml(exec_res.xml_bytes)
                if ctrl.cancel_event.is_set():
                    raise ScanCancelledError("Scan stopped by user.")

                _update_scan_progress(
                    db, job, 92, "Correlating services & computing baseline delta"
                )
                return _ingest_parsed_result(
                    db=db,
                    job=job,
                    parsed=parsed,
                    settings=cfg,
                    allow_remote_intel=allow_remote_intel,
                )
            except ScanCancelledError:
                db.rollback()
                return _mark_scan_stopped(db, scan_id)
            except Exception as exc:
                db.rollback()
                if ctrl.cancel_event.is_set():
                    return _mark_scan_stopped(db, scan_id)
                failed_job = db.get(ScanJob, scan_id)
                if failed_job is not None:
                    failed_job.status = "failed"
                    failed_job.status_message = f"Failed: {str(exc)[:200]}"
                    failed_job.error_message = str(exc)
                    failed_job.completed_at = datetime.now(UTC)
                    db.commit()
                    db.refresh(failed_job)
                    return failed_job
                return None
    finally:
        _release_scan_control(scan_id)


def ingest_scan_file(
    db: Session,
    name: str,
    raw_bytes: bytes,
    filename: str = "scan.xml",
    baseline_scan_id: int | None = None,
    allow_remote_intel: bool = False,
    settings: Settings | None = None,
) -> ScanJob:
    """Parse an uploaded Nmap XML or normalized JSON file and run correlation."""
    cfg = settings or get_settings()
    stripped = raw_bytes.lstrip()
    is_json = filename.lower().endswith(".json") or stripped.startswith(b"{")

    parsed = parse_scan_json(raw_bytes) if is_json else parse_nmap_xml(raw_bytes)
    target_spec = _validate_uploaded_hosts_scope(parsed, cfg)

    if baseline_scan_id is not None:
        baseline = db.get(ScanJob, baseline_scan_id)
        if baseline is None:
            raise NetTraceError(f"Baseline scan {baseline_scan_id} not found.")
        if baseline.status != "completed":
            raise NetTraceError(
                f"Baseline scan {baseline_scan_id} must be completed before use."
            )

    job = ScanJob(
        name=name.strip(),
        target_spec=target_spec,
        source_type="json_upload" if is_json else "xml_upload",
        profile="imported_artifact",
        baseline_scan_id=baseline_scan_id,
        status="running",
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    try:
        return _ingest_parsed_result(
            db=db,
            job=job,
            parsed=parsed,
            settings=cfg,
            allow_remote_intel=allow_remote_intel,
        )
    except Exception as exc:
        db.rollback()
        failed_job = db.get(ScanJob, job.id)
        if failed_job is not None:
            failed_job.status = "failed"
            failed_job.error_message = str(exc)
            failed_job.completed_at = datetime.now(UTC)
            db.commit()
        raise

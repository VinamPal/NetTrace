"""End-to-end orchestration pipeline: Scan -> Parse -> Correlate -> Persist -> Delta."""

import copy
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
from app.scanner.nmap_runner import run_nmap_stage, terminate_nmap_process
from app.scanner.profiles import get_profile_spec
from app.schemas.asset import ParsedHost, ParsedScanResult
from app.schemas.finding import FindingLifecycle
from app.schemas.scan import ScanCreateRequest, ScanProfileName

STAGE_HOST_BATCH_SIZE = 4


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
        checkpoint_json={
            "stage": "discovery",
            "allow_remote_intel": request.allow_remote_intel,
            "target_tokens": [],
            "live_hosts": [],
            "port_scanned_hosts": [],
            "service_scanned_hosts": [],
            "hosts_data": {},
            "scanner_version": None,
            "elapsed_seconds": 0.0,
        },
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
    done_event: threading.Event = field(default_factory=threading.Event)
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
        ctrl = _SCAN_CONTROLS.pop(scan_id, None)
    if ctrl is not None:
        ctrl.done_event.set()


def wait_scan_worker_exit(scan_id: int, timeout: float = 2.0) -> None:
    """Wait briefly for an unwinding scan worker thread to exit."""
    with _SCAN_CONTROLS_LOCK:
        ctrl = _SCAN_CONTROLS.get(scan_id)
    if ctrl is not None:
        ctrl.done_event.wait(timeout=timeout)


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


def _persist_scan_progress(
    factory: sessionmaker[Session],
    scan_id: int,
    percent: int | None = None,
    message: str | None = None,
    checkpoint: dict[str, Any] | None = None,
    status: str | None = None,
) -> bool:
    """Persist scan progress/checkpoint in a short-lived DB transaction."""
    with factory() as db:
        job = db.get(ScanJob, scan_id)
        if job is None or job.status == "stopped":
            return False
        if status is not None:
            job.status = status
            job.error_message = None
            job.completed_at = None
        if percent is not None:
            job.progress_percent = max(0, min(100, int(percent)))
        if message is not None:
            job.status_message = message.strip()[:250]
        if checkpoint is not None:
            job.checkpoint_json = copy.deepcopy(checkpoint)
        db.commit()
    return True


def _mark_scan_stopped(
    factory: sessionmaker[Session],
    scan_id: int,
    checkpoint: dict[str, Any] | None = None,
) -> ScanJob | None:
    """Persist stopped scan status while retaining checkpoint_json for resume."""
    with factory() as db:
        stopped_job = db.get(ScanJob, scan_id)
        if stopped_job is None:
            return None
        stopped_job.status = "stopped"
        stopped_job.status_message = "Stopped by user (resumable)"
        stopped_job.error_message = None
        stopped_job.completed_at = stopped_job.completed_at or datetime.now(UTC)
        if checkpoint is not None:
            stopped_job.checkpoint_json = copy.deepcopy(checkpoint)
        db.commit()
        db.refresh(stopped_job)
        return stopped_job


def _mark_scan_failed(
    factory: sessionmaker[Session],
    scan_id: int,
    error_text: str,
    checkpoint: dict[str, Any] | None = None,
) -> ScanJob | None:
    """Persist failed status while keeping any finished checkpoint batches."""
    with factory() as db:
        failed_job = db.get(ScanJob, scan_id)
        if failed_job is None:
            return None
        failed_job.status = "failed"
        failed_job.status_message = f"Failed: {error_text[:200]}"
        failed_job.error_message = error_text
        failed_job.completed_at = datetime.now(UTC)
        if checkpoint is not None:
            failed_job.checkpoint_json = copy.deepcopy(checkpoint)
        db.commit()
        db.refresh(failed_job)
        return failed_job


def _merge_host_stage_data(
    hosts_data: dict[str, dict[str, Any]],
    incoming_hosts: list[ParsedHost],
) -> None:
    """Merge host OS/vendor metadata and ports/CPEs incrementally into checkpoint."""
    for incoming in incoming_hosts:
        ip = incoming.ip_address
        if ip not in hosts_data:
            hosts_data[ip] = incoming.model_dump()
            continue

        existing = ParsedHost.model_validate(hosts_data[ip])
        if incoming.hostname:
            existing.hostname = incoming.hostname
        if incoming.mac_address:
            existing.mac_address = incoming.mac_address
        if incoming.mac_vendor:
            existing.mac_vendor = incoming.mac_vendor
        if incoming.status:
            existing.status = incoming.status
        if incoming.os_guess:
            existing.os_guess = incoming.os_guess
        if incoming.os_accuracy is not None:
            existing.os_accuracy = incoming.os_accuracy
        if incoming.os_vendor:
            existing.os_vendor = incoming.os_vendor
        if incoming.device_type:
            existing.device_type = incoming.device_type

        svc_map = {(s.port, s.protocol.lower()): s for s in existing.services}
        for svc in incoming.services:
            svc_map[(svc.port, svc.protocol.lower())] = svc
        existing.services = sorted(svc_map.values(), key=lambda s: (s.port, s.protocol))
        hosts_data[ip] = existing.model_dump()


def _host_open_ports(host_dict: dict[str, Any]) -> list[int]:
    """Extract sorted unique open port numbers from a serialized ParsedHost."""
    ports: set[int] = set()
    for svc in host_dict.get("services") or []:
        if str(svc.get("state", "")).lower() == "open":
            ports.add(int(svc["port"]))
    return sorted(ports)


def _scale_stage_pct(start_pct: int, end_pct: int, task_pct: float) -> int:
    """Scale 0-100 task percentage into [start_pct, end_pct]."""
    clamped = max(0.0, min(100.0, task_pct))
    return int(round(start_pct + (clamped / 100.0) * (end_pct - start_pct)))


def _run_stage_with_progress(
    *,
    factory: sessionmaker[Session],
    scan_id: int,
    ctrl: _ScanControl,
    cfg: Settings,
    target_tokens: list[str],
    profile: str,
    stage: str,
    pct_start: int,
    pct_end: int,
    stage_label: str,
    ports: str | None = None,
) -> ParsedScanResult:
    """Invoke Nmap for one persisted stage with throttled DB progress updates."""
    if ctrl.cancel_event.is_set():
        raise ScanCancelledError("Scan stopped by user.")

    last_reported = {"pct": pct_start - 2, "msg": ""}

    def _on_progress(pct: int, msg: str) -> None:
        if ctrl.cancel_event.is_set():
            return
        full_msg = f"{stage_label} · {msg}"
        if pct >= last_reported["pct"] + 2 or full_msg != last_reported["msg"]:
            last_reported["pct"] = pct
            last_reported["msg"] = full_msg
            if not _persist_scan_progress(factory, scan_id, percent=pct, message=full_msg):
                ctrl.cancel_event.set()

    exec_res = run_nmap_stage(
        target_tokens=target_tokens,
        profile=profile,
        stage=stage,
        ports=ports,
        settings=cfg,
        progress_callback=_on_progress,
        cancel_event=ctrl.cancel_event,
        on_process_start=lambda proc: _attach_scan_process(scan_id, proc),
        pct_mapper=lambda _task, task_pct: _scale_stage_pct(pct_start, pct_end, task_pct),
    )
    if ctrl.cancel_event.is_set():
        raise ScanCancelledError("Scan stopped by user.")
    return parse_nmap_xml(exec_res.xml_bytes)


def _init_checkpoint(
    existing_cp: dict[str, Any] | None,
    target_tokens: list[str],
    allow_remote_intel: bool,
) -> dict[str, Any]:
    """Initialize or upgrade a persisted checkpoint dictionary."""
    cp = copy.deepcopy(existing_cp) if isinstance(existing_cp, dict) else {}
    cp.setdefault("stage", "discovery")
    cp.setdefault("allow_remote_intel", allow_remote_intel)
    cp["target_tokens"] = list(target_tokens)
    cp.setdefault("live_hosts", [])
    cp.setdefault("port_scanned_hosts", [])
    cp.setdefault("service_scanned_hosts", [])
    cp.setdefault("hosts_data", {})
    cp.setdefault("scanner_version", None)
    cp.setdefault("elapsed_seconds", 0.0)
    return cp


def _record_parsed_meta(cp: dict[str, Any], parsed: ParsedScanResult) -> None:
    if parsed.scanner_version:
        cp["scanner_version"] = parsed.scanner_version
    if parsed.elapsed_seconds is not None:
        cp["elapsed_seconds"] = round(
            float(cp.get("elapsed_seconds") or 0.0) + float(parsed.elapsed_seconds),
            2,
        )


def execute_live_scan_job(
    scan_id: int,
    settings: Settings | None = None,
    allow_remote_intel: bool = True,
    session_factory: sessionmaker[Session] | None = None,
) -> ScanJob | None:
    """Execute or resume a staged live Nmap scan job with checkpoint persistence."""
    cfg = settings or get_settings()
    factory = session_factory or get_session_factory()
    ctrl = _acquire_scan_control(scan_id)
    checkpoint: dict[str, Any] | None = None

    try:
        with factory() as db:
            job = db.get(ScanJob, scan_id)
            if job is None:
                return None
            if job.status == "stopped" or ctrl.cancel_event.is_set():
                ctrl.cancel_event.set()
                return _mark_scan_stopped(factory, scan_id, job.checkpoint_json)
            job_target_spec = job.target_spec
            job_profile = job.profile
            existing_cp = job.checkpoint_json

        if not _persist_scan_progress(
            factory,
            scan_id,
            percent=5,
            message="Stage 1/4 · Validating target scope",
            status="running",
        ):
            ctrl.cancel_event.set()
            return _mark_scan_stopped(factory, scan_id, existing_cp)

        try:
            scope = validate_target_spec(
                target_spec=job_target_spec,
                allowed_cidrs=cfg.allowed_cidr_list,
                allow_private_only=cfg.allow_private_only,
                max_scan_hosts=cfg.max_scan_hosts,
            )
            checkpoint = _init_checkpoint(existing_cp, scope.target_tokens, allow_remote_intel)
            total_stages = 2 if job_profile == ScanProfileName.DISCOVERY.value else 4

            # Stage 1: Host Discovery
            if checkpoint["stage"] == "discovery":
                _persist_scan_progress(
                    factory,
                    scan_id,
                    percent=10,
                    message=f"Stage 1/{total_stages} · Host Discovery (-sn)",
                    checkpoint=checkpoint,
                )
                parsed = _run_stage_with_progress(
                    factory=factory,
                    scan_id=scan_id,
                    ctrl=ctrl,
                    cfg=cfg,
                    target_tokens=scope.target_tokens,
                    profile=job_profile,
                    stage="discovery",
                    pct_start=10,
                    pct_end=25,
                    stage_label=f"Stage 1/{total_stages}",
                )
                _record_parsed_meta(checkpoint, parsed)
                _merge_host_stage_data(checkpoint["hosts_data"], parsed.hosts)

                discovered = [
                    h.ip_address for h in parsed.hosts if h.status.lower() == "up"
                ]
                if job_profile != ScanProfileName.DISCOVERY.value:
                    # Keep explicit single-IP targets so firewalled hosts still reach -Pn Stage 2.
                    explicit_ips = [t for t in scope.target_tokens if "/" not in t]
                    merged_live = list(dict.fromkeys([*discovered, *explicit_ips]))
                    for ip in explicit_ips:
                        if ip not in checkpoint["hosts_data"]:
                            checkpoint["hosts_data"][ip] = ParsedHost(
                                ip_address=ip, status="up"
                            ).model_dump()
                    checkpoint["live_hosts"] = merged_live
                    checkpoint["stage"] = "port_scan" if merged_live else "correlate"
                    next_msg = (
                        f"Stage 1/4 Complete · {len(merged_live)} live target(s) found"
                        if merged_live
                        else "Stage 1/4 Complete · 0 reachable hosts found"
                    )
                else:
                    checkpoint["live_hosts"] = discovered
                    checkpoint["stage"] = "correlate"
                    next_msg = f"Stage 1/2 Complete · {len(discovered)} host(s) up"

                if not _persist_scan_progress(
                    factory, scan_id, percent=25, message=next_msg, checkpoint=checkpoint
                ):
                    raise ScanCancelledError("Scan stopped by user.")

            # Stage 2: Incremental Port Scan in host batches
            if checkpoint["stage"] == "port_scan":
                live_hosts: list[str] = list(checkpoint["live_hosts"])
                done_ports = set(checkpoint["port_scanned_hosts"])
                remaining = [ip for ip in live_hosts if ip not in done_ports]
                total_count = max(len(live_hosts), 1)
                completed_count = len(done_ports)

                for offset in range(0, len(remaining), STAGE_HOST_BATCH_SIZE):
                    batch = remaining[offset : offset + STAGE_HOST_BATCH_SIZE]
                    pct_start = 25 + int((completed_count / total_count) * 35)
                    pct_end = max(
                        pct_start + 1,
                        25 + int(((completed_count + len(batch)) / total_count) * 35),
                    )
                    batch_label = (
                        f"Stage 2/4 · Port Scan ({completed_count + 1}-"
                        f"{completed_count + len(batch)}/{total_count})"
                    )
                    _persist_scan_progress(
                        factory,
                        scan_id,
                        percent=pct_start,
                        message=f"{batch_label} · {', '.join(batch[:2])}",
                    )
                    parsed = _run_stage_with_progress(
                        factory=factory,
                        scan_id=scan_id,
                        ctrl=ctrl,
                        cfg=cfg,
                        target_tokens=batch,
                        profile=job_profile,
                        stage="port_scan",
                        pct_start=pct_start,
                        pct_end=pct_end,
                        stage_label=batch_label,
                    )
                    _record_parsed_meta(checkpoint, parsed)
                    _merge_host_stage_data(checkpoint["hosts_data"], parsed.hosts)
                    for ip in batch:
                        if ip not in done_ports:
                            checkpoint["port_scanned_hosts"].append(ip)
                            done_ports.add(ip)
                    completed_count = len(done_ports)
                    if not _persist_scan_progress(
                        factory,
                        scan_id,
                        percent=pct_end,
                        message=(
                            f"Stage 2/4 · Scanned ports on "
                            f"{completed_count}/{total_count} host(s)"
                        ),
                        checkpoint=checkpoint,
                    ):
                        raise ScanCancelledError("Scan stopped by user.")

                checkpoint["stage"] = "service_nse"
                if not _persist_scan_progress(
                    factory,
                    scan_id,
                    percent=60,
                    message="Stage 2/4 Complete · Preparing targeted service & NSE audit",
                    checkpoint=checkpoint,
                ):
                    raise ScanCancelledError("Scan stopped by user.")

            # Stage 3: Per-host Service Detection & Safe NSE on exact open ports
            if checkpoint["stage"] == "service_nse":
                live_hosts = list(checkpoint["live_hosts"])
                done_svc = set(checkpoint["service_scanned_hosts"])
                hosts_with_ports: list[tuple[str, list[int]]] = []
                for ip in live_hosts:
                    if ip in done_svc:
                        continue
                    open_ports = _host_open_ports(checkpoint["hosts_data"].get(ip, {}))
                    if not open_ports:
                        checkpoint["service_scanned_hosts"].append(ip)
                        done_svc.add(ip)
                    else:
                        hosts_with_ports.append((ip, open_ports))

                total_open = max(len(hosts_with_ports), 1)
                for idx, (ip, open_ports) in enumerate(hosts_with_ports):
                    pct_start = 60 + int((idx / total_open) * 28)
                    pct_end = max(pct_start + 1, 60 + int(((idx + 1) / total_open) * 28))
                    port_arg = ",".join(str(p) for p in open_ports)
                    svc_label = f"Stage 3/4 · Service/NSE ({idx + 1}/{total_open}: {ip})"
                    _persist_scan_progress(
                        factory,
                        scan_id,
                        percent=pct_start,
                        message=f"{svc_label} · {len(open_ports)} open port(s)",
                    )
                    parsed = _run_stage_with_progress(
                        factory=factory,
                        scan_id=scan_id,
                        ctrl=ctrl,
                        cfg=cfg,
                        target_tokens=[ip],
                        profile=job_profile,
                        stage="service_nse",
                        ports=port_arg,
                        pct_start=pct_start,
                        pct_end=pct_end,
                        stage_label=svc_label,
                    )
                    _record_parsed_meta(checkpoint, parsed)
                    _merge_host_stage_data(checkpoint["hosts_data"], parsed.hosts)
                    checkpoint["service_scanned_hosts"].append(ip)
                    if not _persist_scan_progress(
                        factory,
                        scan_id,
                        percent=pct_end,
                        message=f"Stage 3/4 · Fingerprinted {ip}",
                        checkpoint=checkpoint,
                    ):
                        raise ScanCancelledError("Scan stopped by user.")

                checkpoint["stage"] = "correlate"
                if not _persist_scan_progress(
                    factory,
                    scan_id,
                    percent=88,
                    message=f"Stage {total_stages}/{total_stages} · Correlating CVEs & deltas",
                    checkpoint=checkpoint,
                ):
                    raise ScanCancelledError("Scan stopped by user.")

            # Stage 4: Correlation, Persistence & Baseline Delta
            if ctrl.cancel_event.is_set():
                raise ScanCancelledError("Scan stopped by user.")

            hosts = [
                ParsedHost.model_validate(h)
                for h in checkpoint["hosts_data"].values()
            ]
            final_parsed = ParsedScanResult(
                scanner_version=checkpoint.get("scanner_version"),
                elapsed_seconds=checkpoint.get("elapsed_seconds") or None,
                hosts=hosts,
            )
            effective_remote = bool(checkpoint.get("allow_remote_intel", allow_remote_intel))

            with factory() as db:
                final_job = db.get(ScanJob, scan_id)
                if final_job is None:
                    return None
                if final_job.status == "stopped" or ctrl.cancel_event.is_set():
                    raise ScanCancelledError("Scan stopped by user.")

                # Defensive cleanup if a previous Stage 4 correlation attempt aborted.
                existing_snaps = db.scalars(
                    select(HostSnapshot).where(HostSnapshot.scan_id == scan_id)
                ).all()
                for snap in existing_snaps:
                    db.delete(snap)
                db.flush()

                checkpoint["stage"] = "done"
                final_job.checkpoint_json = copy.deepcopy(checkpoint)
                return _ingest_parsed_result(
                    db=db,
                    job=final_job,
                    parsed=final_parsed,
                    settings=cfg,
                    allow_remote_intel=effective_remote,
                )
        except ScanCancelledError:
            return _mark_scan_stopped(factory, scan_id, checkpoint)
        except Exception as exc:
            if ctrl.cancel_event.is_set():
                return _mark_scan_stopped(factory, scan_id, checkpoint)
            return _mark_scan_failed(factory, scan_id, str(exc), checkpoint)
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

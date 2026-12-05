"""Historical finding lifecycle reconciliation and baseline-vs-current scan diffs."""

from datetime import UTC, datetime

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
from app.schemas.finding import (
    CorrelatedFindingDTO,
    FindingDeltaItem,
    FindingLifecycle,
    PortDeltaItem,
    ScanDeltaSummary,
)


def resolve_baseline_scan(
    db: Session,
    current_scan_id: int,
    requested_baseline_id: int | None = None,
) -> ScanJob | None:
    """Resolve an explicit baseline scan or pick the most recent prior completed scan."""
    if requested_baseline_id is not None:
        if requested_baseline_id == current_scan_id:
            raise NetTraceError("A scan cannot use itself as its baseline.")
        baseline = db.get(ScanJob, requested_baseline_id)
        if baseline is None:
            raise NetTraceError(f"Baseline scan {requested_baseline_id} was not found.")
        if baseline.status != "completed":
            raise NetTraceError(
                f"Baseline scan {requested_baseline_id} is '{baseline.status}', not 'completed'."
            )
        return baseline

    return db.scalar(
        select(ScanJob)
        .where(ScanJob.id < current_scan_id, ScanJob.status == "completed")
        .order_by(ScanJob.id.desc())
    )


def _ensure_vulnerability_row(db: Session, dto: CorrelatedFindingDTO) -> None:
    """Ensure the referenced CVE exists in `vulnerabilities` before saving Finding."""
    existing = db.get(Vulnerability, dto.cve_id)
    if existing is not None:
        return
    db.add(
        Vulnerability(
            cve_id=dto.cve_id,
            description=dto.intel.description,
            cvss_v3_score=dto.intel.cvss_v3_score,
            cvss_vector=dto.intel.cvss_vector,
            severity=dto.intel.severity,
            cwe_ids_json=dto.intel.cwe_ids,
            is_kev=dto.intel.is_kev,
            kev_date_added=dto.intel.kev_date_added,
            epss_score=dto.intel.epss_score,
            epss_percentile=dto.intel.epss_percentile,
            references_json=dto.intel.references,
        )
    )
    db.flush()


def reconcile_findings_lifecycle(
    db: Session,
    current_scan: ScanJob,
    correlated_findings: list[CorrelatedFindingDTO],
    scanned_assets_by_ip: dict[str, Asset],
) -> dict[str, list[Finding]]:
    """Upsert deduplicated findings and transition lifecycle states across scans."""
    now = datetime.now(UTC)
    buckets: dict[str, list[Finding]] = {
        FindingLifecycle.NEW: [],
        FindingLifecycle.PERSISTENT: [],
        FindingLifecycle.REOPENED: [],
        FindingLifecycle.REMEDIATED: [],
    }

    active_keys: set[tuple[int, int, str, str]] = set()
    for dto in correlated_findings:
        asset = scanned_assets_by_ip.get(dto.ip_address)
        if asset is None:
            continue

        _ensure_vulnerability_row(db, dto)
        proto = dto.protocol.lower()
        key = (asset.id, dto.port, proto, dto.cve_id)
        active_keys.add(key)

        existing = db.scalar(
            select(Finding).where(
                Finding.asset_id == asset.id,
                Finding.port == dto.port,
                Finding.protocol == proto,
                Finding.cve_id == dto.cve_id,
            )
        )

        if existing is None:
            finding = Finding(
                asset_id=asset.id,
                first_scan_id=current_scan.id,
                latest_scan_id=current_scan.id,
                port=dto.port,
                protocol=proto,
                service_name=dto.service_name,
                cpe_23=dto.cpe_23,
                cve_id=dto.cve_id,
                sources_json=dto.sources,
                match_method=dto.match_method,
                match_confidence=dto.match_confidence,
                composite_risk_score=dto.composite_risk_score,
                risk_tier=dto.risk_tier.value,
                lifecycle_status=FindingLifecycle.NEW.value,
                remediation_note=dto.remediation_note,
                first_seen_at=now,
                last_seen_at=now,
            )
            db.add(finding)
            buckets[FindingLifecycle.NEW].append(finding)
        else:
            prev_status = existing.lifecycle_status
            if prev_status == FindingLifecycle.REMEDIATED.value:
                new_status = FindingLifecycle.REOPENED.value
            else:
                new_status = FindingLifecycle.PERSISTENT.value

            existing.latest_scan_id = current_scan.id
            existing.service_name = dto.service_name or existing.service_name
            existing.cpe_23 = dto.cpe_23 or existing.cpe_23
            existing.sources_json = sorted(set(existing.sources_json or []) | set(dto.sources))
            existing.match_method = dto.match_method
            existing.match_confidence = max(existing.match_confidence, dto.match_confidence)
            existing.composite_risk_score = dto.composite_risk_score
            existing.risk_tier = dto.risk_tier.value
            existing.lifecycle_status = new_status
            existing.remediation_note = dto.remediation_note
            existing.last_seen_at = now
            buckets[new_status].append(existing)

    # Mark previously active findings on scanned assets as REMEDIATED if no longer observed.
    scanned_asset_ids = [asset.id for asset in scanned_assets_by_ip.values()]
    if scanned_asset_ids:
        prior_active = db.scalars(
            select(Finding).where(
                Finding.asset_id.in_(scanned_asset_ids),
                Finding.lifecycle_status.in_(
                    [
                        FindingLifecycle.NEW.value,
                        FindingLifecycle.PERSISTENT.value,
                        FindingLifecycle.REOPENED.value,
                    ]
                ),
            )
        ).all()

        for prior in prior_active:
            key = (prior.asset_id, prior.port, prior.protocol.lower(), prior.cve_id)
            if key not in active_keys:
                prior.lifecycle_status = FindingLifecycle.REMEDIATED.value
                prior.latest_scan_id = current_scan.id
                prior.last_seen_at = now
                buckets[FindingLifecycle.REMEDIATED].append(prior)

    db.commit()
    return buckets


def _load_scan_surface(
    db: Session, scan_id: int
) -> tuple[dict[int, str], dict[tuple[str, int, str], str | None]]:
    """Load up-host IP map and open port map for a given scan_id."""
    snapshots = db.scalars(
        select(HostSnapshot).where(HostSnapshot.scan_id == scan_id)
    ).all()
    if not snapshots:
        return {}, {}

    asset_ids = [s.asset_id for s in snapshots]
    assets = db.scalars(select(Asset).where(Asset.id.in_(asset_ids))).all()
    ip_by_asset = {a.id: a.ip_address for a in assets}

    hosts: dict[int, str] = {}
    for snap in snapshots:
        if snap.status.lower() == "up" and snap.asset_id in ip_by_asset:
            hosts[snap.asset_id] = ip_by_asset[snap.asset_id]

    snap_ids = [s.id for s in snapshots if s.asset_id in hosts]
    ports: dict[tuple[str, int, str], str | None] = {}
    if snap_ids:
        observations = db.scalars(
            select(ServiceObservation).where(
                ServiceObservation.snapshot_id.in_(snap_ids),
                ServiceObservation.state == "open",
            )
        ).all()
        for obs in observations:
            ip = ip_by_asset.get(obs.asset_id)
            if ip:
                ports[(ip, obs.port, obs.protocol.lower())] = obs.service_name

    return hosts, ports


def _to_finding_delta_item(db: Session, finding: Finding) -> FindingDeltaItem:
    asset = db.get(Asset, finding.asset_id)
    ip = asset.ip_address if asset else "unknown"
    return FindingDeltaItem(
        ip_address=ip,
        port=finding.port,
        protocol=finding.protocol,
        cve_id=finding.cve_id,
        risk_tier=finding.risk_tier,
        composite_risk_score=finding.composite_risk_score,
    )


def compute_and_store_scan_delta(
    db: Session,
    current_scan: ScanJob,
    baseline_scan: ScanJob,
    lifecycle_buckets: dict[str, list[Finding]] | None = None,
) -> ScanDeltaSummary:
    """Compute host/port/finding deltas against a baseline scan and store ScanDelta."""
    base_hosts, base_ports = _load_scan_surface(db, baseline_scan.id)
    curr_hosts, curr_ports = _load_scan_surface(db, current_scan.id)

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

    buckets = lifecycle_buckets or {}
    new_findings = [_to_finding_delta_item(db, f) for f in buckets.get(FindingLifecycle.NEW, [])]
    persistent_findings = [
        _to_finding_delta_item(db, f) for f in buckets.get(FindingLifecycle.PERSISTENT, [])
    ]
    remediated_findings = [
        _to_finding_delta_item(db, f) for f in buckets.get(FindingLifecycle.REMEDIATED, [])
    ]
    reopened_findings = [
        _to_finding_delta_item(db, f) for f in buckets.get(FindingLifecycle.REOPENED, [])
    ]

    summary = ScanDeltaSummary(
        scan_id=current_scan.id,
        baseline_scan_id=baseline_scan.id,
        new_hosts=new_hosts,
        removed_hosts=removed_hosts,
        new_ports=new_ports,
        closed_ports=closed_ports,
        new_findings=new_findings,
        persistent_findings=persistent_findings,
        remediated_findings=remediated_findings,
        reopened_findings=reopened_findings,
    )

    existing_delta = db.scalar(
        select(ScanDelta).where(ScanDelta.scan_id == current_scan.id)
    )
    payload = summary.model_dump()
    if existing_delta is None:
        db.add(
            ScanDelta(
                scan_id=current_scan.id,
                baseline_scan_id=baseline_scan.id,
                new_hosts_count=len(new_hosts),
                new_ports_count=len(new_ports),
                closed_ports_count=len(closed_ports),
                new_findings_count=len(new_findings) + len(reopened_findings),
                remediated_findings_count=len(remediated_findings),
                diff_payload_json=payload,
            )
        )
    else:
        existing_delta.baseline_scan_id = baseline_scan.id
        existing_delta.new_hosts_count = len(new_hosts)
        existing_delta.new_ports_count = len(new_ports)
        existing_delta.closed_ports_count = len(closed_ports)
        existing_delta.new_findings_count = len(new_findings) + len(reopened_findings)
        existing_delta.remediated_findings_count = len(remediated_findings)
        existing_delta.diff_payload_json = payload

    db.commit()
    return summary

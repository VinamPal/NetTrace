"""Tests for multi-source correlation, deduplication, and historical scan deltas."""

from pathlib import Path

from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.correlation.correlator import correlate_scan
from app.correlation.delta_engine import (
    compute_and_store_scan_delta,
    reconcile_findings_lifecycle,
    resolve_baseline_scan,
)
from app.db.models import Asset, Finding, HostSnapshot, ScanJob, ServiceObservation
from app.db.session import create_db_engine, init_db
from app.intel.feed_manager import FeedManager
from app.scanner.nmap_parser import parse_nmap_xml
from app.schemas.asset import ParsedScanResult
from app.schemas.finding import FindingLifecycle
from app.schemas.intel import CVEIntelRecord


def _setup_db(tmp_path: Path) -> tuple[Session, Settings]:
    db_file = tmp_path / "corr_delta.db"
    settings = Settings(data_dir=tmp_path, database_url=f"sqlite:///{db_file.as_posix()}")
    settings.ensure_directories()
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
    return factory(), settings


def _seed_lab_intel(fm: FeedManager) -> None:
    fm.seed_offline_intel(
        records=[
            CVEIntelRecord(
                cve_id="CVE-2011-2523",
                description="vsftpd 2.3.4 backdoor",
                cvss_v3_score=9.8,
                severity="CRITICAL",
                is_kev=True,
                epss_score=0.94,
            ),
            CVEIntelRecord(
                cve_id="CVE-2014-0160",
                description="OpenSSL Heartbleed",
                cvss_v3_score=7.5,
                severity="HIGH",
                is_kev=True,
                epss_score=0.97,
            ),
            CVEIntelRecord(
                cve_id="CVE-2008-1657",
                description="OpenSSH 4.7p1 flaw",
                cvss_v3_score=6.5,
                severity="MEDIUM",
                is_kev=False,
                epss_score=0.12,
            ),
            CVEIntelRecord(
                cve_id="CVE-2012-2122",
                description="MySQL 5.0 auth bypass",
                cvss_v3_score=8.1,
                severity="HIGH",
                is_kev=False,
                epss_score=0.80,
            ),
        ],
        cache_mappings={
            "cpe:2.3:a:vsftpd:vsftpd:2.3.4:*:*:*:*:*:*:*": ["CVE-2011-2523"],
            "cpe:2.3:a:openssl:openssl:0.9.8g:*:*:*:*:*:*:*": ["CVE-2014-0160"],
            "cpe:2.3:a:openbsd:openssh:4.7p1:*:*:*:*:*:*:*": ["CVE-2008-1657"],
            "cpe:2.3:a:mysql:mysql:5.0.51a:*:*:*:*:*:*:*": ["CVE-2012-2122"],
        },
    )


def _persist_parsed_scan(
    db: Session, name: str, parsed: ParsedScanResult, host_scores: dict[str, float]
) -> tuple[ScanJob, dict[str, Asset]]:
    job = ScanJob(
        name=name,
        target_spec="192.168.56.101,192.168.56.102",
        source_type="xml_upload",
        profile="standard_service",
        status="completed",
    )
    db.add(job)
    db.flush()

    assets_by_ip: dict[str, Asset] = {}
    for host in parsed.hosts:
        asset = db.query(Asset).filter(Asset.ip_address == host.ip_address).one_or_none()
        score = host_scores.get(host.ip_address, 0.0)
        if asset is None:
            asset = Asset(
                ip_address=host.ip_address,
                hostname=host.hostname,
                mac_address=host.mac_address,
                os_family=host.os_guess,
                latest_risk_score=score,
            )
            db.add(asset)
            db.flush()
        else:
            asset.latest_risk_score = score

        assets_by_ip[host.ip_address] = asset
        open_count = sum(1 for s in host.services if s.state == "open")
        snap = HostSnapshot(
            scan_id=job.id,
            asset_id=asset.id,
            status=host.status,
            os_guess=host.os_guess,
            os_accuracy=host.os_accuracy,
            open_port_count=open_count,
            attack_surface_score=score,
        )
        db.add(snap)
        db.flush()

        for svc in host.services:
            db.add(
                ServiceObservation(
                    snapshot_id=snap.id,
                    asset_id=asset.id,
                    port=svc.port,
                    protocol=svc.protocol,
                    state=svc.state,
                    service_name=svc.service_name,
                    product=svc.product,
                    version=svc.version,
                    extrainfo=svc.extrainfo,
                    cpe_23=svc.cpe_23,
                    nse_metadata_json=svc.nse_scripts or None,
                )
            )
    db.commit()
    return job, assets_by_ip


def test_cross_source_deduplication_and_historical_delta(tmp_path: Path) -> None:
    db, settings = _setup_db(tmp_path)
    fixtures_dir = Path(__file__).parent / "fixtures"
    parsed_v1 = parse_nmap_xml((fixtures_dir / "lab_scan_v1.xml").read_bytes())
    parsed_v2 = parse_nmap_xml((fixtures_dir / "lab_scan_v2.xml").read_bytes())

    try:
        with FeedManager(db=db, settings=settings) as fm:
            _seed_lab_intel(fm)

            # Scan 1: CVE-2014-0160 appears in BOTH CPE lookup and <script id="vulners">
            corr1 = correlate_scan(parsed_v1, fm, allow_remote=False)
            assert corr1.raw_detection_count == 4
            assert len(corr1.deduplicated_findings) == 3

            heartbleed = next(
                f for f in corr1.deduplicated_findings if f.cve_id == "CVE-2014-0160"
            )
            assert "nmap_nse" in heartbleed.sources
            assert "nvd" in heartbleed.sources
            assert "cisa_kev" in heartbleed.sources
            assert heartbleed.match_method == "multi_source_confirmed"

            scan1, assets1 = _persist_parsed_scan(db, "Baseline Scan", parsed_v1, corr1.host_scores)
            buckets1 = reconcile_findings_lifecycle(
                db, scan1, corr1.deduplicated_findings, assets1
            )
            assert len(buckets1[FindingLifecycle.NEW]) == 3

            # Scan 2: ports 21, 443, 8080 closed; port 3306 MySQL opened
            corr2 = correlate_scan(parsed_v2, fm, allow_remote=False)
            scan2, assets2 = _persist_parsed_scan(db, "Followup Scan", parsed_v2, corr2.host_scores)
            buckets2 = reconcile_findings_lifecycle(
                db, scan2, corr2.deduplicated_findings, assets2
            )

            assert {f.cve_id for f in buckets2[FindingLifecycle.NEW]} == {"CVE-2012-2122"}
            assert {f.cve_id for f in buckets2[FindingLifecycle.PERSISTENT]} == {"CVE-2008-1657"}
            assert {f.cve_id for f in buckets2[FindingLifecycle.REMEDIATED]} == {
                "CVE-2011-2523",
                "CVE-2014-0160",
            }

            baseline = resolve_baseline_scan(db, scan2.id)
            assert baseline is not None and baseline.id == scan1.id

            delta = compute_and_store_scan_delta(db, scan2, baseline, buckets2)
            assert {(p.ip_address, p.port) for p in delta.new_ports} == {("192.168.56.101", 3306)}
            assert {(p.ip_address, p.port) for p in delta.closed_ports} == {
                ("192.168.56.101", 21),
                ("192.168.56.101", 443),
                ("192.168.56.102", 8080),
            }
            assert len(delta.remediated_findings) == 2

            # Scan 3 (re-introducing v1) should mark remediated CVEs as REOPENED
            scan3, assets3 = _persist_parsed_scan(
                db, "Regression Scan", parsed_v1, corr1.host_scores
            )
            buckets3 = reconcile_findings_lifecycle(
                db, scan3, corr1.deduplicated_findings, assets3
            )
            assert {f.cve_id for f in buckets3[FindingLifecycle.REOPENED]} == {
                "CVE-2011-2523",
                "CVE-2014-0160",
            }
            assert db.query(Finding).count() == 4
    finally:
        db.close()
        db.get_bind().dispose()

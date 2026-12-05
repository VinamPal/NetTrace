"""Multi-source vulnerability correlator and cross-source deduplicator."""

from dataclasses import dataclass, field

from app.core.cpe import parse_cpe
from app.correlation.risk_scorer import (
    build_remediation_note,
    compute_composite_risk,
    compute_host_attack_surface_score,
)
from app.intel.feed_manager import FeedManager
from app.schemas.asset import ParsedScanResult, ParsedService
from app.schemas.finding import CorrelatedFindingDTO, RiskTier
from app.schemas.intel import CVEIntelRecord


@dataclass
class CorrelationBatchResult:
    """Output of correlating a complete ParsedScanResult across threat feeds."""

    raw_detection_count: int = 0
    deduplicated_findings: list[CorrelatedFindingDTO] = field(default_factory=list)
    critical_or_kev_count: int = 0
    host_scores: dict[str, float] = field(default_factory=dict)


def _infer_service_match_quality(service: ParsedService) -> tuple[str, float]:
    """Estimate match method and confidence based on CPE/version specificity."""
    if service.cpe_23:
        parsed = parse_cpe(service.cpe_23)
        if parsed and parsed.product != "*" and parsed.version not in ("*", "-", ""):
            return "cpe_exact", 0.95
        return "cpe_partial", 0.78
    if service.product and service.version:
        return "product_version", 0.72
    return "product_keyword", 0.55


def _merge_finding(
    existing: CorrelatedFindingDTO,
    incoming_sources: list[str],
    incoming_method: str,
    incoming_confidence: float,
    intel: CVEIntelRecord,
) -> CorrelatedFindingDTO:
    """Merge duplicate CVE hits for the same host+port+protocol across sources."""
    merged_sources = sorted(set(existing.sources) | set(incoming_sources))
    best_confidence = max(existing.match_confidence, incoming_confidence)

    method = existing.match_method
    if existing.match_method != incoming_method:
        method = "multi_source_confirmed"

    score, tier = compute_composite_risk(
        intel=intel,
        port=existing.port,
        match_confidence=best_confidence,
    )
    return existing.model_copy(
        update={
            "sources": merged_sources,
            "match_method": method,
            "match_confidence": best_confidence,
            "composite_risk_score": score,
            "risk_tier": tier,
            "intel": intel,
        }
    )


def correlate_scan(
    parsed_scan: ParsedScanResult,
    feed_manager: FeedManager,
    *,
    allow_remote: bool = True,
) -> CorrelationBatchResult:
    """Correlate parsed services and NSE outputs against multi-source threat intel."""
    dedup_map: dict[tuple[str, int, str, str], CorrelatedFindingDTO] = {}
    raw_detection_count = 0
    host_finding_scores: dict[str, list[float]] = {}
    host_open_ports: dict[str, int] = {}

    for host in parsed_scan.hosts:
        if host.status.lower() != "up":
            continue

        open_services = [svc for svc in host.services if svc.state.lower() == "open"]
        host_open_ports[host.ip_address] = len(open_services)
        host_finding_scores.setdefault(host.ip_address, [])

        for svc in open_services:
            match_method, match_conf = _infer_service_match_quality(svc)

            # Source A: CPE / product-version lookup via NVD + KEV + EPSS cache
            if svc.cpe_23 or svc.product:
                feed_records = feed_manager.lookup_cves_for_service(
                    cpe_23=svc.cpe_23,
                    product=svc.product,
                    version=svc.version,
                    allow_remote=allow_remote,
                )
                for rec in feed_records:
                    raw_detection_count += 1
                    key = (host.ip_address, svc.port, svc.protocol.lower(), rec.cve_id)
                    sources = list(rec.sources) or ["nvd"]
                    if key in dedup_map:
                        dedup_map[key] = _merge_finding(
                            dedup_map[key], sources, match_method, match_conf, rec
                        )
                    else:
                        score, tier = compute_composite_risk(rec, svc.port, match_conf)
                        dedup_map[key] = CorrelatedFindingDTO(
                            ip_address=host.ip_address,
                            port=svc.port,
                            protocol=svc.protocol.lower(),
                            service_name=svc.service_name,
                            product=svc.product,
                            version=svc.version,
                            cpe_23=svc.cpe_23,
                            cve_id=rec.cve_id,
                            sources=sorted(set(sources)),
                            match_method=match_method,
                            match_confidence=match_conf,
                            composite_risk_score=score,
                            risk_tier=tier,
                            remediation_note=build_remediation_note(
                                svc.service_name,
                                svc.product,
                                svc.version,
                                rec.cve_id,
                                rec.is_kev,
                            ),
                            intel=rec,
                        )

            # Source B: Direct CVE references extracted from safe/uploaded NSE scripts
            if svc.nse_cves:
                nse_records = feed_manager.get_cve_records(
                    svc.nse_cves, allow_remote=allow_remote
                )
                for cve_id in svc.nse_cves:
                    raw_detection_count += 1
                    rec = nse_records.get(cve_id) or CVEIntelRecord(
                        cve_id=cve_id,
                        severity="MEDIUM",
                        sources=["nmap_nse"],
                    )
                    nse_sources = sorted(set(rec.sources) | {"nmap_nse"})
                    enriched_rec = rec.model_copy(update={"sources": nse_sources})
                    key = (host.ip_address, svc.port, svc.protocol.lower(), cve_id)
                    if key in dedup_map:
                        dedup_map[key] = _merge_finding(
                            dedup_map[key], nse_sources, "nse_script", 0.85, enriched_rec
                        )
                    else:
                        score, tier = compute_composite_risk(enriched_rec, svc.port, 0.85)
                        dedup_map[key] = CorrelatedFindingDTO(
                            ip_address=host.ip_address,
                            port=svc.port,
                            protocol=svc.protocol.lower(),
                            service_name=svc.service_name,
                            product=svc.product,
                            version=svc.version,
                            cpe_23=svc.cpe_23,
                            cve_id=cve_id,
                            sources=nse_sources,
                            match_method="nse_script",
                            match_confidence=0.85,
                            composite_risk_score=score,
                            risk_tier=tier,
                            remediation_note=build_remediation_note(
                                svc.service_name,
                                svc.product,
                                svc.version,
                                cve_id,
                                enriched_rec.is_kev,
                            ),
                            intel=enriched_rec,
                        )

    deduplicated = sorted(
        dedup_map.values(),
        key=lambda f: (-f.composite_risk_score, f.ip_address, f.port, f.cve_id),
    )

    for finding in deduplicated:
        host_finding_scores.setdefault(finding.ip_address, []).append(
            finding.composite_risk_score
        )

    host_scores = {
        ip: compute_host_attack_surface_score(
            host_open_ports.get(ip, 0),
            host_finding_scores.get(ip, []),
        )
        for ip in host_open_ports
    }

    critical_or_kev = sum(
        1
        for f in deduplicated
        if f.risk_tier == RiskTier.CRITICAL or f.intel.is_kev
    )

    return CorrelationBatchResult(
        raw_detection_count=raw_detection_count,
        deduplicated_findings=deduplicated,
        critical_or_kev_count=critical_or_kev,
        host_scores=host_scores,
    )

"""Unit tests for composite risk scoring and host attack-surface metrics."""

from app.correlation.risk_scorer import (
    build_remediation_note,
    compute_composite_risk,
    compute_host_attack_surface_score,
)
from app.schemas.finding import RiskTier
from app.schemas.intel import CVEIntelRecord


def test_kev_and_high_epss_produce_critical_score() -> None:
    intel = CVEIntelRecord(
        cve_id="CVE-2011-2523",
        cvss_v3_score=9.8,
        severity="CRITICAL",
        is_kev=True,
        epss_score=0.95,
    )
    score, tier = compute_composite_risk(intel, port=21, match_confidence=0.95)
    assert score >= 95.0
    assert tier == RiskTier.CRITICAL


def test_low_severity_non_kev_scores_low_or_medium() -> None:
    intel = CVEIntelRecord(
        cve_id="CVE-2020-9999",
        cvss_v3_score=3.1,
        severity="LOW",
        is_kev=False,
        epss_score=0.01,
    )
    score, tier = compute_composite_risk(intel, port=9999, match_confidence=0.6)
    assert score < 35.0
    assert tier == RiskTier.LOW


def test_host_attack_surface_score_and_remediation_note() -> None:
    assert compute_host_attack_surface_score(0, []) == 0.0
    assert compute_host_attack_surface_score(4, []) == 10.0
    score = compute_host_attack_surface_score(4, [95.0, 50.0])
    assert 75.0 <= score <= 100.0

    note = build_remediation_note("ftp", "vsftpd", "2.3.4", "CVE-2011-2523", is_kev=True)
    assert "CISA KEV" in note
    assert "vsftpd 2.3.4" in note
    assert "CVE-2011-2523" in note

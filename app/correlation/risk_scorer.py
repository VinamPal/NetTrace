"""Composite risk scoring and remediation recommendation engine."""

from app.schemas.finding import RiskTier
from app.schemas.intel import CVEIntelRecord

# Common high-exposure remote access, cleartext, database, or web-admin ports.
HIGH_EXPOSURE_PORTS = frozenset(
    {
        21,
        22,
        23,
        25,
        80,
        135,
        139,
        443,
        445,
        1433,
        3306,
        3389,
        5432,
        5900,
        6379,
        8080,
        8443,
    }
)


def compute_composite_risk(
    intel: CVEIntelRecord,
    port: int,
    match_confidence: float,
) -> tuple[float, RiskTier]:
    """Compute an explainable 0-100 risk score and priority tier.

    Weights:
    - CVSS severity: up to 55 points (defaults to 5.0 if unscored)
    - FIRST EPSS probability: up to 20 points
    - CISA KEV active exploitation: 15 points
    - Network port exposure + match confidence: up to 10 points
    """
    cvss = intel.cvss_v3_score if intel.cvss_v3_score is not None else 5.0
    cvss = max(0.0, min(10.0, cvss))
    cvss_component = (cvss / 10.0) * 55.0

    epss = intel.epss_score if intel.epss_score is not None else 0.0
    epss = max(0.0, min(1.0, epss))
    epss_component = epss * 20.0

    kev_component = 15.0 if intel.is_kev else 0.0

    exposure_component = 6.0 if port in HIGH_EXPOSURE_PORTS else 3.0
    confidence_component = max(0.0, min(1.0, match_confidence)) * 4.0

    raw_score = (
        cvss_component
        + epss_component
        + kev_component
        + exposure_component
        + confidence_component
    )
    total = round(min(100.0, max(0.0, raw_score)), 2)

    if total >= 80.0 or (intel.is_kev and total >= 65.0):
        tier = RiskTier.CRITICAL
    elif total >= 60.0:
        tier = RiskTier.HIGH
    elif total >= 35.0:
        tier = RiskTier.MEDIUM
    elif total > 0.0:
        tier = RiskTier.LOW
    else:
        tier = RiskTier.INFO

    return total, tier


def compute_host_attack_surface_score(
    open_port_count: int,
    finding_scores: list[float],
) -> float:
    """Summarize a host's attack surface on a 0-100 scale."""
    if open_port_count <= 0 and not finding_scores:
        return 0.0

    port_exposure = min(20.0, open_port_count * 2.5)
    if not finding_scores:
        return round(port_exposure, 2)

    peak_score = max(finding_scores)
    # Volume bonus saturates cleanly so many low findings don't outweigh one critical.
    extra_volume = min(15.0, max(0, len(finding_scores) - 1) * 2.5)
    combined = (peak_score * 0.70) + port_exposure + extra_volume
    return round(min(100.0, combined), 2)


def build_remediation_note(
    service_name: str | None,
    product: str | None,
    version: str | None,
    cve_id: str,
    is_kev: bool,
) -> str:
    """Generate concise, defensive remediation guidance for a correlated finding."""
    svc_label = product or service_name or "affected service"
    if version:
        svc_label = f"{svc_label} {version}"

    urgency = (
        "Priority action (CISA KEV actively exploited): "
        if is_kev
        else "Recommended action: "
    )
    return (
        f"{urgency}Patch or upgrade {svc_label} to a vendor-supported release "
        f"addressing {cve_id}, and restrict unnecessary network exposure if "
        "immediate patching is not feasible."
    )

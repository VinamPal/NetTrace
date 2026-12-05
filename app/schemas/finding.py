"""Pydantic schemas for correlated findings, risk tiers, and scan deltas."""

from enum import StrEnum

from pydantic import BaseModel, Field

from app.schemas.intel import CVEIntelRecord


class RiskTier(StrEnum):
    """Normalized composite risk priority tiers."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class FindingLifecycle(StrEnum):
    """Historical finding state across recurring scans."""

    NEW = "NEW"
    PERSISTENT = "PERSISTENT"
    REMEDIATED = "REMEDIATED"
    REOPENED = "REOPENED"


class CorrelatedFindingDTO(BaseModel):
    """Deduplicated vulnerability finding enriched across threat-intel sources."""

    ip_address: str
    port: int = Field(ge=0, le=65535)
    protocol: str = "tcp"
    service_name: str | None = None
    product: str | None = None
    version: str | None = None
    cpe_23: str | None = None
    cve_id: str
    sources: list[str] = Field(default_factory=list)
    match_method: str = "cpe_exact"
    match_confidence: float = Field(ge=0.0, le=1.0, default=0.8)
    composite_risk_score: float = Field(ge=0.0, le=100.0, default=0.0)
    risk_tier: RiskTier = RiskTier.MEDIUM
    remediation_note: str = ""
    intel: CVEIntelRecord


class PortDeltaItem(BaseModel):
    """Port exposure change between baseline and current scan."""

    ip_address: str
    port: int
    protocol: str
    service_name: str | None = None


class FindingDeltaItem(BaseModel):
    """Finding status change between baseline and current scan."""

    ip_address: str
    port: int
    protocol: str
    cve_id: str
    risk_tier: str
    composite_risk_score: float


class ScanDeltaSummary(BaseModel):
    """Structured baseline-vs-current scan diff."""

    scan_id: int
    baseline_scan_id: int
    new_hosts: list[str] = Field(default_factory=list)
    removed_hosts: list[str] = Field(default_factory=list)
    new_ports: list[PortDeltaItem] = Field(default_factory=list)
    closed_ports: list[PortDeltaItem] = Field(default_factory=list)
    new_findings: list[FindingDeltaItem] = Field(default_factory=list)
    persistent_findings: list[FindingDeltaItem] = Field(default_factory=list)
    remediated_findings: list[FindingDeltaItem] = Field(default_factory=list)
    reopened_findings: list[FindingDeltaItem] = Field(default_factory=list)

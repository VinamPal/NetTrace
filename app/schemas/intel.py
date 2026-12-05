"""Pydantic schemas for multi-source threat intelligence records and sync status."""

from datetime import datetime

from pydantic import BaseModel, Field


class CVEIntelRecord(BaseModel):
    """Canonical vulnerability intelligence record merged across NVD, KEV, and EPSS."""

    cve_id: str
    description: str | None = None
    cvss_v3_score: float | None = None
    cvss_vector: str | None = None
    severity: str = "UNKNOWN"
    cwe_ids: list[str] = Field(default_factory=list)
    is_kev: bool = False
    kev_date_added: str | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    references: list[str] = Field(default_factory=list)
    affected_cpes: list[str] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list)


class KEVEntry(BaseModel):
    """Single entry from the CISA Known Exploited Vulnerabilities catalog."""

    cve_id: str
    vendor_project: str | None = None
    product: str | None = None
    vulnerability_name: str | None = None
    date_added: str | None = None
    short_description: str | None = None
    required_action: str | None = None
    known_ransomware_campaign_use: str | None = None


class EPSSScore(BaseModel):
    """FIRST Exploit Prediction Scoring System metric for a CVE."""

    cve_id: str
    epss: float = Field(ge=0.0, le=1.0)
    percentile: float = Field(ge=0.0, le=1.0)


class FeedSyncResult(BaseModel):
    """Outcome summary of a threat-intelligence feed synchronization."""

    source: str
    status: str
    records_updated: int = 0
    synced_at: datetime | None = None
    details: str | None = None

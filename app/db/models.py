"""Normalized relational ORM schema for NetTrace."""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(UTC)


class ScanJob(Base):
    """Represents a single discovery/assessment execution or XML import."""

    __tablename__ = "scan_jobs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    target_spec: Mapped[str] = mapped_column(String(512), nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), default="live_nmap", nullable=False)
    profile: Mapped[str] = mapped_column(String(64), default="standard_service", nullable=False)
    baseline_scan_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True
    )
    status: Mapped[str] = mapped_column(String(32), default="pending", index=True, nullable=False)
    progress_percent: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    status_message: Mapped[str | None] = mapped_column(String(255), nullable=True)
    is_archived: Mapped[bool] = mapped_column(Boolean, default=False, index=True, nullable=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    summary_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    checkpoint_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)

    host_snapshots: Mapped[list["HostSnapshot"]] = relationship(
        back_populates="scan_job", cascade="all, delete-orphan"
    )


class Asset(Base):
    """Persistent network host tracked across multiple scans."""

    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ip_address: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    mac_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mac_vendor: Mapped[str | None] = mapped_column(String(255), nullable=True)
    device_type: Mapped[str | None] = mapped_column(String(128), nullable=True)
    os_family: Mapped[str | None] = mapped_column(String(128), nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    latest_risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    is_archived: Mapped[bool] = mapped_column(Boolean, default=False, index=True, nullable=False)

    snapshots: Mapped[list["HostSnapshot"]] = relationship(
        back_populates="asset", cascade="all, delete-orphan"
    )
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="asset", cascade="all, delete-orphan"
    )


class HostSnapshot(Base):
    """Point-in-time observation of an Asset during a specific ScanJob."""

    __tablename__ = "host_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True, nullable=False
    )
    asset_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("assets.id", ondelete="CASCADE"), index=True, nullable=False
    )
    status: Mapped[str] = mapped_column(String(24), default="up", nullable=False)
    os_guess: Mapped[str | None] = mapped_column(String(255), nullable=True)
    os_accuracy: Mapped[int | None] = mapped_column(Integer, nullable=True)
    os_vendor: Mapped[str | None] = mapped_column(String(128), nullable=True)
    device_type: Mapped[str | None] = mapped_column(String(128), nullable=True)
    mac_vendor: Mapped[str | None] = mapped_column(String(255), nullable=True)
    open_port_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    attack_surface_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)

    scan_job: Mapped["ScanJob"] = relationship(back_populates="host_snapshots")
    asset: Mapped["Asset"] = relationship(back_populates="snapshots")
    services: Mapped[list["ServiceObservation"]] = relationship(
        back_populates="host_snapshot", cascade="all, delete-orphan"
    )


class ServiceObservation(Base):
    """Discovered network port/service captured inside a HostSnapshot."""

    __tablename__ = "service_observations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    snapshot_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("host_snapshots.id", ondelete="CASCADE"), index=True, nullable=False
    )
    asset_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("assets.id", ondelete="CASCADE"), index=True, nullable=False
    )
    port: Mapped[int] = mapped_column(Integer, index=True, nullable=False)
    protocol: Mapped[str] = mapped_column(String(16), default="tcp", nullable=False)
    state: Mapped[str] = mapped_column(String(24), default="open", nullable=False)
    service_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    product: Mapped[str | None] = mapped_column(String(255), nullable=True)
    version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    extrainfo: Mapped[str | None] = mapped_column(String(255), nullable=True)
    cpe_23: Mapped[str | None] = mapped_column(String(255), index=True, nullable=True)
    nse_metadata_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)

    host_snapshot: Mapped["HostSnapshot"] = relationship(back_populates="services")


class Vulnerability(Base):
    """Canonical cached CVE record enriched from NVD, CISA KEV, and FIRST EPSS."""

    __tablename__ = "vulnerabilities"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    cvss_v3_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(128), nullable=True)
    severity: Mapped[str] = mapped_column(String(24), default="UNKNOWN", nullable=False)
    cwe_ids_json: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    is_kev: Mapped[bool] = mapped_column(Boolean, default=False, index=True, nullable=False)
    kev_date_added: Mapped[str | None] = mapped_column(String(32), nullable=True)
    epss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    references_json: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    last_synced_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class Finding(Base):
    """Deduplicated vulnerability finding tied to an Asset + Port + Protocol + CVE."""

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint(
            "asset_id",
            "port",
            "protocol",
            "cve_id",
            name="uq_finding_asset_port_proto_cve",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("assets.id", ondelete="CASCADE"), index=True, nullable=False
    )
    first_scan_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False
    )
    latest_scan_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True, nullable=False
    )
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(String(16), default="tcp", nullable=False)
    service_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    cpe_23: Mapped[str | None] = mapped_column(String(255), nullable=True)
    cve_id: Mapped[str] = mapped_column(
        String(32),
        ForeignKey("vulnerabilities.cve_id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    sources_json: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    match_method: Mapped[str] = mapped_column(String(32), default="cpe_exact", nullable=False)
    match_confidence: Mapped[float] = mapped_column(Float, default=0.8, nullable=False)
    composite_risk_score: Mapped[float] = mapped_column(
        Float, default=0.0, index=True, nullable=False
    )
    risk_tier: Mapped[str] = mapped_column(String(24), default="MEDIUM", index=True, nullable=False)
    lifecycle_status: Mapped[str] = mapped_column(
        String(24), default="NEW", index=True, nullable=False
    )
    remediation_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_archived: Mapped[bool] = mapped_column(Boolean, default=False, index=True, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

    asset: Mapped["Asset"] = relationship(back_populates="findings")
    vulnerability: Mapped["Vulnerability"] = relationship()


class ScanDelta(Base):
    """Materialized historical diff comparing a ScanJob against its baseline ScanJob."""

    __tablename__ = "scan_deltas"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("scan_jobs.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    baseline_scan_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False
    )
    new_hosts_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    new_ports_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    closed_ports_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    new_findings_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    remediated_findings_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    diff_payload_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class FeedSyncLog(Base):
    """Audit log for NVD, CISA KEV, and FIRST EPSS feed synchronization."""

    __tablename__ = "feed_sync_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    records_updated: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    synced_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    details: Mapped[str | None] = mapped_column(Text, nullable=True)


class CpeCveCache(Base):
    """Cached mapping from normalized CPE/keyword query keys to CVE IDs."""

    __tablename__ = "cpe_cve_cache"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    cache_key: Mapped[str] = mapped_column(String(320), unique=True, index=True, nullable=False)
    source: Mapped[str] = mapped_column(String(32), default="nvd", nullable=False)
    cve_ids_json: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    synced_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

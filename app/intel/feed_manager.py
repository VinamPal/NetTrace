"""Cache-first multi-source threat intelligence aggregator (NVD, CISA KEV, FIRST EPSS)."""

from datetime import UTC, datetime, timedelta
from typing import Self

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.core.cpe import normalize_cpe_to_23, parse_cpe
from app.core.exceptions import FeedError
from app.db.models import CpeCveCache, FeedSyncLog, Vulnerability
from app.intel.epss_client import EPSSClient
from app.intel.kev_client import KEVClient
from app.intel.nvd_client import NVDClient
from app.schemas.intel import CVEIntelRecord, FeedSyncResult, KEVEntry


def _ensure_utc(dt: datetime) -> datetime:
    """Normalize SQLite-loaded datetimes to timezone-aware UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _vuln_to_record(vuln: Vulnerability, sources: list[str] | None = None) -> CVEIntelRecord:
    """Convert an ORM Vulnerability row into a CVEIntelRecord DTO."""
    inferred_sources = list(sources) if sources else ["nvd"]
    if vuln.is_kev and "cisa_kev" not in inferred_sources:
        inferred_sources.append("cisa_kev")
    if vuln.epss_score is not None and "epss" not in inferred_sources:
        inferred_sources.append("epss")

    return CVEIntelRecord(
        cve_id=vuln.cve_id,
        description=vuln.description,
        cvss_v3_score=vuln.cvss_v3_score,
        cvss_vector=vuln.cvss_vector,
        severity=vuln.severity,
        cwe_ids=list(vuln.cwe_ids_json or []),
        is_kev=vuln.is_kev,
        kev_date_added=vuln.kev_date_added,
        epss_score=vuln.epss_score,
        epss_percentile=vuln.epss_percentile,
        references=list(vuln.references_json or []),
        sources=inferred_sources,
    )


class FeedManager:
    """Coordinates SQLite threat-intel caching with NVD, CISA KEV, and FIRST EPSS."""

    def __init__(
        self,
        db: Session,
        settings: Settings | None = None,
        nvd_client: NVDClient | None = None,
        kev_client: KEVClient | None = None,
        epss_client: EPSSClient | None = None,
    ) -> None:
        self.db = db
        self.settings = settings or get_settings()
        self._owns_nvd = nvd_client is None
        self._owns_kev = kev_client is None
        self._owns_epss = epss_client is None
        self.nvd_client = nvd_client or NVDClient(api_key=self.settings.nvd_api_key)
        self.kev_client = kev_client or KEVClient(
            cache_file=self.settings.data_dir / "feeds" / "cisa_kev.json"
        )
        self.epss_client = epss_client or EPSSClient()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    def close(self) -> None:
        """Close any HTTP clients owned by this FeedManager."""
        if self._owns_nvd:
            self.nvd_client.close()
        if self._owns_kev:
            self.kev_client.close()
        if self._owns_epss:
            self.epss_client.close()

    def _log_sync(
        self, source: str, status: str, records_updated: int, details: str | None = None
    ) -> FeedSyncLog:
        entry = FeedSyncLog(
            source=source,
            status=status,
            records_updated=records_updated,
            synced_at=datetime.now(UTC),
            details=details,
        )
        self.db.add(entry)
        self.db.commit()
        self.db.refresh(entry)
        return entry

    def upsert_vulnerabilities(self, records: list[CVEIntelRecord]) -> int:
        """Insert or merge CVEIntelRecord entries into the local SQLite cache."""
        if not records:
            return 0

        now = datetime.now(UTC)
        count = 0
        for rec in records:
            cve_id = rec.cve_id.strip().upper()
            existing = self.db.get(Vulnerability, cve_id)
            if existing is None:
                vuln = Vulnerability(
                    cve_id=cve_id,
                    description=rec.description,
                    cvss_v3_score=rec.cvss_v3_score,
                    cvss_vector=rec.cvss_vector,
                    severity=rec.severity,
                    cwe_ids_json=rec.cwe_ids,
                    is_kev=rec.is_kev,
                    kev_date_added=rec.kev_date_added,
                    epss_score=rec.epss_score,
                    epss_percentile=rec.epss_percentile,
                    references_json=rec.references,
                    last_synced_at=now,
                )
                self.db.add(vuln)
            else:
                if rec.description:
                    existing.description = rec.description
                if rec.cvss_v3_score is not None:
                    existing.cvss_v3_score = rec.cvss_v3_score
                if rec.cvss_vector:
                    existing.cvss_vector = rec.cvss_vector
                if rec.severity and rec.severity != "UNKNOWN":
                    existing.severity = rec.severity
                if rec.cwe_ids:
                    existing.cwe_ids_json = rec.cwe_ids
                if rec.is_kev:
                    existing.is_kev = True
                if rec.kev_date_added:
                    existing.kev_date_added = rec.kev_date_added
                if rec.epss_score is not None:
                    existing.epss_score = rec.epss_score
                if rec.epss_percentile is not None:
                    existing.epss_percentile = rec.epss_percentile
                if rec.references:
                    existing.references_json = rec.references
                existing.last_synced_at = now
            count += 1

        self.db.commit()
        return count

    def sync_kev(self, force: bool = False) -> FeedSyncResult:
        """Sync CISA KEV catalog (or load local cache) and flag matching CVEs."""
        try:
            if not force and self.kev_client.is_cache_fresh(self.settings.feed_cache_ttl_hours):
                kev_map = self.kev_client.load_cached()
                mode = "cached"
            else:
                kev_map = self.kev_client.fetch_and_cache()
                mode = "remote"
        except FeedError as exc:
            self._log_sync("cisa_kev", "failed", 0, str(exc))
            raise

        updated = self._apply_kev_map(kev_map)
        log = self._log_sync(
            "cisa_kev",
            "success",
            updated,
            f"Loaded {len(kev_map)} KEV entries ({mode}); updated {updated} cached CVEs.",
        )
        return FeedSyncResult(
            source="cisa_kev",
            status="success",
            records_updated=updated,
            synced_at=log.synced_at,
            details=log.details,
        )

    def _apply_kev_map(self, kev_map: dict[str, KEVEntry]) -> int:
        """Apply KEV flags to existing Vulnerability rows in SQLite."""
        if not kev_map:
            return 0
        existing_vulns = self.db.scalars(
            select(Vulnerability).where(Vulnerability.cve_id.in_(list(kev_map.keys())))
        ).all()
        updated = 0
        for vuln in existing_vulns:
            entry = kev_map.get(vuln.cve_id)
            if entry and (not vuln.is_kev or vuln.kev_date_added != entry.date_added):
                vuln.is_kev = True
                vuln.kev_date_added = entry.date_added
                updated += 1
        if updated:
            self.db.commit()
        return updated

    def enrich_cves_with_epss(
        self, cve_ids: list[str], force: bool = False
    ) -> FeedSyncResult:
        """Fetch FIRST EPSS probabilities for CVEs missing scores in SQLite."""
        normalized = sorted({c.strip().upper() for c in cve_ids if c.strip()})
        if not normalized:
            return FeedSyncResult(source="epss", status="skipped", records_updated=0)

        if force:
            targets = normalized
        else:
            existing = self.db.scalars(
                select(Vulnerability).where(Vulnerability.cve_id.in_(normalized))
            ).all()
            have_epss = {v.cve_id for v in existing if v.epss_score is not None}
            targets = [c for c in normalized if c not in have_epss]

        if not targets:
            return FeedSyncResult(
                source="epss",
                status="cached",
                records_updated=0,
                details="All requested CVEs already have cached EPSS scores.",
            )

        try:
            scores = self.epss_client.fetch_scores(targets)
        except FeedError as exc:
            self._log_sync("epss", "failed", 0, str(exc))
            raise

        updated = 0
        for cve_id, score in scores.items():
            vuln = self.db.get(Vulnerability, cve_id)
            if vuln is None:
                vuln = Vulnerability(cve_id=cve_id, severity="UNKNOWN")
                self.db.add(vuln)
            vuln.epss_score = score.epss
            vuln.epss_percentile = score.percentile
            updated += 1
        if updated:
            self.db.commit()

        log = self._log_sync(
            "epss",
            "success",
            updated,
            f"Enriched {updated} CVE records with FIRST EPSS scores.",
        )
        return FeedSyncResult(
            source="epss",
            status="success",
            records_updated=updated,
            synced_at=log.synced_at,
            details=log.details,
        )

    @staticmethod
    def build_service_cache_key(
        cpe_23: str | None, product: str | None, version: str | None
    ) -> str | None:
        """Construct a deterministic cache key from a CPE 2.3 or product/version."""
        if cpe_23:
            normalized = normalize_cpe_to_23(cpe_23)
            parsed = parse_cpe(normalized)
            if parsed and parsed.product != "*":
                return f"cpe:{normalized}"
        if product and product.strip():
            parts = [product.strip().lower()]
            if version and version.strip():
                parts.append(version.strip().lower())
            return f"kw:{' '.join(parts)}"
        return None

    def _overlay_cached_kev(self, records: list[CVEIntelRecord]) -> None:
        """Overlay cached CISA KEV status onto newly fetched NVD records."""
        if not records or not self.kev_client.cache_file.is_file():
            return
        kev_map = self.kev_client.load_cached()
        for rec in records:
            entry = kev_map.get(rec.cve_id)
            if entry:
                rec.is_kev = True
                rec.kev_date_added = entry.date_added
                if "cisa_kev" not in rec.sources:
                    rec.sources.append("cisa_kev")

    def _is_cache_valid(self, cached_entry: CpeCveCache, allow_remote: bool) -> bool:
        """Check whether a CpeCveCache entry can be served without a remote fetch."""
        if not allow_remote:
            return True
        ttl = timedelta(hours=self.settings.feed_cache_ttl_hours)
        return datetime.now(UTC) - _ensure_utc(cached_entry.synced_at) < ttl

    def lookup_cves_for_service(
        self,
        cpe_23: str | None,
        product: str | None,
        version: str | None,
        *,
        allow_remote: bool = True,
    ) -> list[CVEIntelRecord]:
        """Return enriched CVEIntelRecord matches for a service (cache-first)."""
        cache_key = self.build_service_cache_key(cpe_23, product, version)
        if not cache_key:
            return []

        cached = self.db.scalar(
            select(CpeCveCache).where(CpeCveCache.cache_key == cache_key)
        )
        if cached is not None and self._is_cache_valid(cached, allow_remote):
            if not cached.cve_ids_json:
                return []
            vulns = self.db.scalars(
                select(Vulnerability).where(Vulnerability.cve_id.in_(cached.cve_ids_json))
            ).all()
            return [_vuln_to_record(v) for v in vulns]

        if not allow_remote:
            return []

        try:
            if cache_key.startswith("cpe:"):
                records = self.nvd_client.fetch_by_cpe(cache_key[4:])
            else:
                records = self.nvd_client.fetch_by_keyword(cache_key[3:])
        except FeedError as exc:
            self._log_sync("nvd", "failed", 0, f"Offline/remote error for {cache_key}: {exc}")
            if cached is not None and cached.cve_ids_json:
                vulns = self.db.scalars(
                    select(Vulnerability).where(Vulnerability.cve_id.in_(cached.cve_ids_json))
                ).all()
                return [_vuln_to_record(v) for v in vulns]
            return []

        self._overlay_cached_kev(records)
        self.upsert_vulnerabilities(records)

        cve_ids = [r.cve_id for r in records]
        if cve_ids:
            try:
                self.enrich_cves_with_epss(cve_ids)
            except FeedError:
                # EPSS enrichment is best-effort so NVD findings still persist.
                pass

        now = datetime.now(UTC)
        if cached is None:
            self.db.add(
                CpeCveCache(
                    cache_key=cache_key,
                    source="nvd",
                    cve_ids_json=cve_ids,
                    synced_at=now,
                )
            )
        else:
            cached.cve_ids_json = cve_ids
            cached.synced_at = now
        self.db.commit()

        self._log_sync("nvd", "success", len(records), f"Lookup {cache_key} -> {len(cve_ids)} CVEs")

        if not cve_ids:
            return []
        vulns = self.db.scalars(
            select(Vulnerability).where(Vulnerability.cve_id.in_(cve_ids))
        ).all()
        return [_vuln_to_record(v) for v in vulns]

    def get_cve_records(
        self, cve_ids: list[str], *, allow_remote: bool = True
    ) -> dict[str, CVEIntelRecord]:
        """Fetch or load cached CVEIntelRecord metadata for explicit CVE IDs."""
        normalized = sorted({c.strip().upper() for c in cve_ids if c.strip()})
        if not normalized:
            return {}

        existing = self.db.scalars(
            select(Vulnerability).where(Vulnerability.cve_id.in_(normalized))
        ).all()
        result: dict[str, CVEIntelRecord] = {v.cve_id: _vuln_to_record(v) for v in existing}

        missing = [cid for cid in normalized if cid not in result]
        if missing and allow_remote:
            fetched: list[CVEIntelRecord] = []
            for cid in missing:
                try:
                    rec = self.nvd_client.fetch_by_cve_id(cid)
                    if rec is not None:
                        fetched.append(rec)
                except FeedError:
                    continue
            self._overlay_cached_kev(fetched)
            self.upsert_vulnerabilities(fetched)
            if fetched:
                try:
                    self.enrich_cves_with_epss([r.cve_id for r in fetched])
                except FeedError:
                    pass
                refreshed = self.db.scalars(
                    select(Vulnerability).where(
                        Vulnerability.cve_id.in_([r.cve_id for r in fetched])
                    )
                ).all()
                for v in refreshed:
                    result[v.cve_id] = _vuln_to_record(v)

        return result

    def seed_offline_intel(
        self,
        records: list[CVEIntelRecord],
        cache_mappings: dict[str, list[str]],
    ) -> int:
        """Seed SQLite vulnerabilities and CPE/keyword mappings for offline operation."""
        updated = self.upsert_vulnerabilities(records)
        now = datetime.now(UTC)
        for raw_key, cve_ids in cache_mappings.items():
            key = raw_key.strip()
            if key.startswith("cpe:2.3:"):
                key = f"cpe:{normalize_cpe_to_23(key)}"
            normalized_ids = sorted({c.strip().upper() for c in cve_ids if c.strip()})
            existing = self.db.scalar(
                select(CpeCveCache).where(CpeCveCache.cache_key == key)
            )
            if existing is None:
                self.db.add(
                    CpeCveCache(
                        cache_key=key,
                        source="offline_seed",
                        cve_ids_json=normalized_ids,
                        synced_at=now,
                    )
                )
            else:
                existing.cve_ids_json = normalized_ids
                existing.synced_at = now
        self.db.commit()
        self._log_sync("offline_seed", "success", updated, f"Seeded {len(cache_mappings)} keys.")
        return updated

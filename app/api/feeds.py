"""REST API endpoints for threat-intelligence feed status, KEV sync, and demo seeding."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db.models import CpeCveCache, FeedSyncLog, Vulnerability
from app.db.session import get_db
from app.intel.feed_manager import FeedManager
from app.intel.lab_seed import get_offline_lab_seed
from app.schemas.intel import FeedSyncResult

router = APIRouter(prefix="/feeds", tags=["feeds"])


@router.get("/status")
def get_feeds_status(db: Annotated[Session, Depends(get_db)]) -> dict[str, Any]:
    """Return local SQLite threat-intel cache statistics and recent sync logs."""
    vuln_count = db.query(Vulnerability).count()
    kev_count = db.query(Vulnerability).filter(Vulnerability.is_kev.is_(True)).count()
    cpe_cache_count = db.query(CpeCveCache).count()
    logs = db.scalars(
        select(FeedSyncLog).order_by(FeedSyncLog.id.desc()).limit(15)
    ).all()

    return {
        "cached_cves": vuln_count,
        "cached_kev_cves": kev_count,
        "cached_cpe_queries": cpe_cache_count,
        "recent_logs": [
            {
                "id": log.id,
                "source": log.source,
                "status": log.status,
                "records_updated": log.records_updated,
                "synced_at": log.synced_at,
                "details": log.details,
            }
            for log in logs
        ],
    }


@router.post("/sync-kev", response_model=FeedSyncResult)
def sync_cisa_kev(db: Annotated[Session, Depends(get_db)]) -> FeedSyncResult:
    """Download and cache the latest CISA Known Exploited Vulnerabilities catalog."""
    settings = get_settings()
    with FeedManager(db=db, settings=settings) as fm:
        return fm.sync_kev(force=True)


@router.post("/seed-demo")
def seed_demo_intel(db: Annotated[Session, Depends(get_db)]) -> dict[str, Any]:
    """Seed SQLite with curated offline VirtualBox lab CVE records for fast demos."""
    settings = get_settings()
    records, mappings = get_offline_lab_seed()
    with FeedManager(db=db, settings=settings) as fm:
        updated = fm.seed_offline_intel(records=records, cache_mappings=mappings)
    return {
        "status": "success",
        "cves_seeded": updated,
        "cpe_keys_seeded": len(mappings),
    }

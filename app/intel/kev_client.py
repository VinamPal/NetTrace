"""CISA Known Exploited Vulnerabilities (KEV) catalog client and local cache."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

from app.core.exceptions import FeedError
from app.intel.base import build_http_client, fetch_json
from app.schemas.intel import KEVEntry

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)


def parse_kev_payload(payload: dict[str, Any]) -> dict[str, KEVEntry]:
    """Parse CISA KEV JSON payload into a CVE-keyed lookup dictionary."""
    entries: dict[str, KEVEntry] = {}
    for item in payload.get("vulnerabilities", []) or []:
        if not isinstance(item, dict) or not item.get("cveID"):
            continue
        cve_id = str(item["cveID"]).strip().upper()
        entries[cve_id] = KEVEntry(
            cve_id=cve_id,
            vendor_project=item.get("vendorProject"),
            product=item.get("product"),
            vulnerability_name=item.get("vulnerabilityName"),
            date_added=item.get("dateAdded"),
            short_description=item.get("shortDescription"),
            required_action=item.get("requiredAction"),
            known_ransomware_campaign_use=item.get("knownRansomwareCampaignUse"),
        )
    return entries


class KEVClient:
    """Client for fetching and locally caching the CISA KEV catalog."""

    def __init__(
        self,
        cache_file: Path,
        feed_url: str = CISA_KEV_URL,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.cache_file = cache_file
        self.feed_url = feed_url
        self._owns_client = http_client is None
        self.client = http_client or build_http_client(timeout_seconds=30.0)

    def close(self) -> None:
        """Close the owned HTTP client if applicable."""
        if self._owns_client:
            self.client.close()

    def load_cached(self) -> dict[str, KEVEntry]:
        """Load cached KEV entries from disk if present."""
        if not self.cache_file.is_file():
            return {}
        try:
            payload = json.loads(self.cache_file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise FeedError(f"Failed to read cached CISA KEV file: {exc}") from exc
        if not isinstance(payload, dict):
            raise FeedError("Cached CISA KEV file is malformed.")
        return parse_kev_payload(payload)

    def is_cache_fresh(self, ttl_hours: int) -> bool:
        """Return True if the local KEV cache file exists and is within TTL."""
        if not self.cache_file.is_file():
            return False
        mtime = datetime.fromtimestamp(self.cache_file.stat().st_mtime, tz=UTC)
        return datetime.now(UTC) - mtime < timedelta(hours=ttl_hours)

    def fetch_and_cache(self) -> dict[str, KEVEntry]:
        """Download the latest CISA KEV JSON catalog and persist it locally."""
        payload = fetch_json(self.client, self.feed_url, source_name="CISA KEV")
        self.cache_file.parent.mkdir(parents=True, exist_ok=True)
        self.cache_file.write_text(json.dumps(payload), encoding="utf-8")
        return parse_kev_payload(payload)

"""FIRST Exploit Prediction Scoring System (EPSS) batch lookup client."""

from typing import Any

import httpx

from app.intel.base import build_http_client, fetch_json
from app.schemas.intel import EPSSScore

FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"


def parse_epss_payload(payload: dict[str, Any]) -> dict[str, EPSSScore]:
    """Parse FIRST EPSS API JSON response into a CVE-keyed dictionary."""
    scores: dict[str, EPSSScore] = {}
    for row in payload.get("data", []) or []:
        if not isinstance(row, dict) or not row.get("cve"):
            continue
        cve_id = str(row["cve"]).strip().upper()
        try:
            epss_val = float(row["epss"])
            pct_val = float(row["percentile"])
        except (KeyError, TypeError, ValueError):
            continue
        scores[cve_id] = EPSSScore(cve_id=cve_id, epss=epss_val, percentile=pct_val)
    return scores


class EPSSClient:
    """Synchronous batch client for FIRST EPSS exploitation probability scores."""

    def __init__(
        self,
        base_url: str = FIRST_EPSS_URL,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.base_url = base_url
        self._owns_client = http_client is None
        self.client = http_client or build_http_client(timeout_seconds=20.0)

    def close(self) -> None:
        """Close the owned HTTP client if applicable."""
        if self._owns_client:
            self.client.close()

    def fetch_scores(self, cve_ids: list[str], batch_size: int = 100) -> dict[str, EPSSScore]:
        """Batch-query EPSS scores for a list of CVE IDs."""
        cleaned = sorted({cve.strip().upper() for cve in cve_ids if cve.strip()})
        if not cleaned:
            return {}

        merged: dict[str, EPSSScore] = {}
        for idx in range(0, len(cleaned), batch_size):
            chunk = cleaned[idx : idx + batch_size]
            payload = fetch_json(
                self.client,
                self.base_url,
                params={"cve": ",".join(chunk)},
                source_name="FIRST EPSS",
            )
            merged.update(parse_epss_payload(payload))
        return merged

"""NVD API v2.0 client and vulnerability JSON parser."""

from typing import Any

import httpx

from app.core.cpe import normalize_cpe_to_23
from app.intel.base import build_http_client, fetch_json
from app.schemas.intel import CVEIntelRecord

NVD_API_V2_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _score_to_severity(score: float | None) -> str:
    """Map a numeric CVSS score onto standard qualitative severity labels."""
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "NONE"


def _extract_metrics(metrics: dict[str, Any]) -> tuple[float | None, str | None, str]:
    """Extract preferred CVSS v3.1 -> v3.0 -> v2 score, vector, and severity."""
    for key in ("cvssMetricV31", "cvssMetricV30"):
        entries = metrics.get(key)
        if isinstance(entries, list) and entries:
            first = entries[0]
            cvss_data = first.get("cvssData", {}) if isinstance(first, dict) else {}
            score = cvss_data.get("baseScore")
            vector = cvss_data.get("vectorString")
            severity = cvss_data.get("baseSeverity") or _score_to_severity(score)
            return (
                float(score) if score is not None else None,
                str(vector) if vector else None,
                str(severity).upper(),
            )

    v2_entries = metrics.get("cvssMetricV2")
    if isinstance(v2_entries, list) and v2_entries:
        first = v2_entries[0]
        cvss_data = first.get("cvssData", {}) if isinstance(first, dict) else {}
        score = cvss_data.get("baseScore")
        vector = cvss_data.get("vectorString")
        severity = first.get("baseSeverity") or _score_to_severity(score)
        return (
            float(score) if score is not None else None,
            str(vector) if vector else None,
            str(severity).upper(),
        )

    return None, None, "UNKNOWN"


def _extract_affected_cpes(cve_obj: dict[str, Any]) -> list[str]:
    """Extract vulnerable CPE 2.3 criteria strings from NVD configuration nodes."""
    cpes: list[str] = []
    seen: set[str] = set()
    for config in cve_obj.get("configurations", []) or []:
        if not isinstance(config, dict):
            continue
        for node in config.get("nodes", []) or []:
            if not isinstance(node, dict):
                continue
            for match in node.get("cpeMatch", []) or []:
                if not isinstance(match, dict):
                    continue
                if match.get("vulnerable", True) and match.get("criteria"):
                    normalized = normalize_cpe_to_23(str(match["criteria"]))
                    if normalized and normalized not in seen:
                        seen.add(normalized)
                        cpes.append(normalized)
    return cpes


def parse_nvd_response(payload: dict[str, Any]) -> list[CVEIntelRecord]:
    """Parse an NVD API v2.0 JSON payload into normalized CVEIntelRecord objects."""
    records: list[CVEIntelRecord] = []
    for item in payload.get("vulnerabilities", []) or []:
        if not isinstance(item, dict):
            continue
        cve_obj = item.get("cve")
        if not isinstance(cve_obj, dict) or not cve_obj.get("id"):
            continue

        cve_id = str(cve_obj["id"]).upper()
        description = None
        for desc in cve_obj.get("descriptions", []) or []:
            if isinstance(desc, dict) and desc.get("lang") == "en" and desc.get("value"):
                description = str(desc["value"])
                break

        metrics = cve_obj.get("metrics", {}) or {}
        score, vector, severity = _extract_metrics(metrics)

        cwe_ids: list[str] = []
        for weakness in cve_obj.get("weaknesses", []) or []:
            if not isinstance(weakness, dict):
                continue
            for desc in weakness.get("description", []) or []:
                val = desc.get("value") if isinstance(desc, dict) else None
                if val and val.startswith("CWE-") and val not in cwe_ids:
                    cwe_ids.append(str(val))

        references: list[str] = []
        for ref in cve_obj.get("references", []) or []:
            url = ref.get("url") if isinstance(ref, dict) else None
            if url and url not in references:
                references.append(str(url))

        records.append(
            CVEIntelRecord(
                cve_id=cve_id,
                description=description,
                cvss_v3_score=score,
                cvss_vector=vector,
                severity=severity,
                cwe_ids=cwe_ids,
                references=references[:10],
                affected_cpes=_extract_affected_cpes(cve_obj),
                sources=["nvd"],
            )
        )
    return records


class NVDClient:
    """Synchronous client for NIST NVD CVE API v2.0."""

    def __init__(
        self,
        api_key: str = "",
        base_url: str = NVD_API_V2_URL,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.base_url = base_url
        self._owns_client = http_client is None
        headers = {"apiKey": api_key} if api_key else None
        self.client = http_client or build_http_client(timeout_seconds=25.0, headers=headers)

    def close(self) -> None:
        """Close the owned HTTP client if applicable."""
        if self._owns_client:
            self.client.close()

    def fetch_by_cpe(self, cpe_23: str, results_per_page: int = 50) -> list[CVEIntelRecord]:
        """Query NVD for CVEs matching a CPE 2.3 string."""
        normalized = normalize_cpe_to_23(cpe_23)
        payload = fetch_json(
            self.client,
            self.base_url,
            params={"cpeName": normalized, "resultsPerPage": results_per_page},
            source_name="NVD API v2.0",
        )
        return parse_nvd_response(payload)

    def fetch_by_keyword(self, keyword: str, results_per_page: int = 30) -> list[CVEIntelRecord]:
        """Query NVD by product/version keyword when an exact CPE is unavailable."""
        payload = fetch_json(
            self.client,
            self.base_url,
            params={"keywordSearch": keyword.strip(), "resultsPerPage": results_per_page},
            source_name="NVD API v2.0",
        )
        return parse_nvd_response(payload)

    def fetch_by_cve_id(self, cve_id: str) -> CVEIntelRecord | None:
        """Fetch canonical metadata for a single CVE ID from NVD."""
        payload = fetch_json(
            self.client,
            self.base_url,
            params={"cveId": cve_id.strip().upper()},
            source_name="NVD API v2.0",
        )
        records = parse_nvd_response(payload)
        return records[0] if records else None

"""Shared HTTP helpers and error handling for threat-intelligence clients."""

from typing import Any

import httpx

from app.core.exceptions import FeedError


def build_http_client(
    timeout_seconds: float = 20.0,
    headers: dict[str, str] | None = None,
) -> httpx.Client:
    """Create a configured synchronous httpx.Client for feed requests."""
    merged_headers = {"User-Agent": "NetTrace/0.1.0 (Defensive Lab Assessment)"}
    if headers:
        merged_headers.update(headers)
    return httpx.Client(
        timeout=httpx.Timeout(timeout_seconds),
        headers=merged_headers,
        follow_redirects=True,
    )


def fetch_json(
    client: httpx.Client,
    url: str,
    params: dict[str, Any] | None = None,
    source_name: str = "threat-feed",
) -> dict[str, Any]:
    """Perform an HTTP GET and return a validated JSON object or raise FeedError."""
    try:
        response = client.get(url, params=params)
        response.raise_for_status()
        payload = response.json()
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        raise FeedError(
            f"{source_name} returned HTTP {status} for {url}"
        ) from exc
    except httpx.HTTPError as exc:
        raise FeedError(f"{source_name} network request failed: {exc}") from exc
    except ValueError as exc:
        raise FeedError(f"{source_name} returned invalid JSON: {exc}") from exc

    if not isinstance(payload, dict):
        raise FeedError(f"{source_name} response payload must be a JSON object.")
    return payload

"""Scan job request, response, and profile schemas."""

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class ScanProfileName(StrEnum):
    """Strictly defensive, non-destructive scan profiles."""

    DISCOVERY = "discovery"
    QUICK_LAB = "quick_lab"
    STANDARD_SERVICE = "standard_service"
    SAFE_NSE_AUDIT = "safe_nse_audit"


class ScanCreateRequest(BaseModel):
    """API request payload to trigger a defensive lab scan."""

    name: str = Field(min_length=1, max_length=160)
    target_spec: str = Field(min_length=1, max_length=512)
    profile: ScanProfileName = ScanProfileName.STANDARD_SERVICE
    baseline_scan_id: int | None = None
    allow_remote_intel: bool = True


class ScanJobResponse(BaseModel):
    """API representation of a scan job."""

    id: int
    name: str
    target_spec: str
    source_type: str
    profile: str
    baseline_scan_id: int | None
    status: str
    progress_percent: int = 0
    status_message: str | None = None
    is_archived: bool = False
    error_message: str | None
    started_at: datetime
    completed_at: datetime | None
    summary_json: dict[str, Any] | None

    model_config = {"from_attributes": True}

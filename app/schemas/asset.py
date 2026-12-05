"""Normalized host, port, and service schemas."""

from typing import Any

from pydantic import BaseModel, Field


class ParsedService(BaseModel):
    """Normalized port and service observation extracted from scan output."""

    port: int = Field(ge=0, le=65535)
    protocol: str = "tcp"
    state: str = "open"
    service_name: str | None = None
    product: str | None = None
    version: str | None = None
    extrainfo: str | None = None
    cpe_23: str | None = None
    cpes: list[str] = Field(default_factory=list)
    nse_scripts: dict[str, Any] = Field(default_factory=dict)
    nse_cves: list[str] = Field(default_factory=list)


class ParsedHost(BaseModel):
    """Normalized host entity extracted from scan output."""

    ip_address: str
    hostname: str | None = None
    mac_address: str | None = None
    mac_vendor: str | None = None
    status: str = "up"
    os_guess: str | None = None
    os_accuracy: int | None = None
    os_vendor: str | None = None
    device_type: str | None = None
    services: list[ParsedService] = Field(default_factory=list)


class ParsedScanResult(BaseModel):
    """Complete parsed scan output ready for persistence and correlation."""

    scanner_version: str | None = None
    command_args: str | None = None
    elapsed_seconds: float | None = None
    hosts: list[ParsedHost] = Field(default_factory=list)

"""Application configuration loaded from environment variables or .env."""

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Central configuration for NetTrace."""

    model_config = SettingsConfigDict(
        env_prefix="NETTRACE_",
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "NetTrace"
    app_version: str = "0.1.0"
    env: str = "development"
    debug: bool = False

    base_dir: Path = PROJECT_ROOT
    data_dir: Path = PROJECT_ROOT / "data"
    database_url: str = f"sqlite:///{(PROJECT_ROOT / 'data' / 'nettrace.db').as_posix()}"

    # Target scope configuration (empty allowed_cidrs + allow_private_only=False allows any IP/CIDR)
    allowed_cidrs: str = ""
    allow_private_only: bool = False
    max_scan_hosts: int = Field(default=4096, ge=1, le=65536)

    # Scanner settings
    nmap_path: str = "nmap"
    scan_timeout_seconds: int = Field(default=600, ge=30, le=3600)

    # Threat intelligence settings
    offline_mode: bool = False
    nvd_api_key: str = ""
    feed_cache_ttl_hours: int = Field(default=24, ge=1, le=720)

    @property
    def allowed_cidr_list(self) -> list[str]:
        """Return non-empty trimmed CIDR strings from configuration."""
        return [item.strip() for item in self.allowed_cidrs.split(",") if item.strip()]

    def ensure_directories(self) -> None:
        """Ensure runtime data subdirectories exist."""
        for subdir in (
            self.data_dir,
            self.data_dir / "feeds",
            self.data_dir / "uploads",
            self.data_dir / "reports",
        ):
            subdir.mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()

"""Application settings loaded from environment variables."""

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VPN_ANALYZER_", env_file=".env", extra="ignore")

    env: str = "development"
    host: str = "127.0.0.1"
    port: int = Field(default=8765, ge=1, le=65535)
    database_url: str = "sqlite:///./data/analyzer.sqlite3"
    scan_interval_seconds: int = Field(default=3600, ge=60)
    batch_size: int = Field(default=50, ge=1, le=50)
    max_concurrent_checks: int = Field(default=2, ge=1, le=10)
    check_timeout_seconds: int = Field(default=25, ge=1, le=300)
    http_probe_url: str = "https://www.example.com/"
    log_level: str = "INFO"
    xray_path: str = "/usr/local/bin/xray"
    sing_box_path: str = "/usr/local/bin/sing-box"

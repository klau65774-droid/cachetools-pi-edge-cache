"""Runtime configuration settings for cachetools-pi-edge-cache."""

from __future__ import annotations

from functools import lru_cache
from typing import Self

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class PiCacheSettings(BaseSettings):
    """Typed environment settings with safe Raspberry Pi 4B 4 GB defaults."""

    model_config = SettingsConfigDict(env_prefix="PI_CACHE_", extra="ignore")

    max_request_bytes: int = Field(default=65_536, ge=1024, le=1_048_576)
    cors_origins: str = Field(default="http://127.0.0.1:5173,http://localhost:5173")
    ram_cap_mb: int = Field(default=4096, ge=256, le=4096)
    thermal_warn_c: float = Field(default=75.0, ge=40.0, le=95.0)
    thermal_crit_c: float = Field(default=80.0, ge=50.0, le=100.0)
    thermal_hysteresis_c: float = Field(default=72.0, ge=35.0, le=90.0)
    default_max_bytes: int = Field(default=64 * 1024 * 1024, ge=4096, le=2 * 1024 * 1024 * 1024)
    wal_batch_size: int = Field(default=16, ge=1, le=1024)
    log_level: str = Field(default="INFO")

    @model_validator(mode="after")
    def validate_governor_and_cors(self) -> Self:
        if not self.thermal_hysteresis_c < self.thermal_warn_c < self.thermal_crit_c:
            raise ValueError("Thermal thresholds must rise from hysteresis to warning to critical")
        if {"*", "null"}.intersection(self.cors_origin_list()):
            raise ValueError("CORS origins must be explicit")
        return self

    def cors_origin_list(self) -> list[str]:
        """Parse comma-separated CORS origins cleanly."""
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache(maxsize=1)
def get_settings() -> PiCacheSettings:
    """Return cached settings singleton."""
    return PiCacheSettings()

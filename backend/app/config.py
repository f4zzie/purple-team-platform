"""Settings come from the environment or `.env`; nothing here can be changed through the API."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal, Self

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[2]
_DEV_SECRET = "development-only-secret-do-not-use-elsewhere"


def _guessable(secret: str) -> bool:
    return len(secret) < 32 or secret == _DEV_SECRET or len(set(secret)) < 10


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="PTP_", env_file=".env", extra="ignore")

    env: Literal["dev", "production"] = "production"
    secret_key: SecretStr = SecretStr("")
    # Accounts, tokens and data belong to one isolated database, never a caller-selected scope.
    tenant_id: str = Field(default="local", pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")
    project_id: str = Field(default="default", pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")
    project_members: str | None = None  # optional strict subset of local accounts

    def admits(self, username: str) -> bool:
        if self.project_members is None:
            return True
        return username.casefold() in {n.strip().casefold() for n in self.project_members.split(",") if n.strip()}

    database_url: str = "sqlite:///./data/ptp.db"
    host: str = "127.0.0.1"
    port: int = Field(default=8101, ge=1, le=65_535)
    allowed_hosts: str = "127.0.0.1,localhost"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    session_idle_minutes: int = Field(default=60, ge=1, le=1440)
    session_absolute_hours: int = Field(default=12, ge=1, le=168)
    login_max_failures: int = Field(default=5, ge=1, le=100)
    login_window_minutes: int = Field(default=15, ge=1, le=1440)

    max_upload_mb: int = Field(default=20, ge=1, le=200)
    event_load_limit: int = Field(default=20_000, ge=100, le=200_000)
    frontend_dir: Path = ROOT / "frontend" / "dist"

    wazuh_indexer_url: str = ""
    wazuh_indexer_user: str = ""
    wazuh_indexer_password: SecretStr = SecretStr("")
    wazuh_manager_url: str = ""
    wazuh_manager_user: str = ""
    wazuh_manager_password: SecretStr = SecretStr("")
    wazuh_ca_file: str = ""

    @field_validator("wazuh_indexer_url", "wazuh_manager_url")
    @classmethod
    def _https(cls, value: str) -> str:
        if value and not value.startswith("https://"):
            raise ValueError("must start with https://")
        return value

    @model_validator(mode="after")
    def _strong_secret(self) -> Self:
        secret = self.secret_key.get_secret_value()
        if self.env == "dev" and not secret:
            self.secret_key = SecretStr(_DEV_SECRET)
        elif self.env != "dev" and _guessable(secret):
            raise ValueError(
                "PTP_SECRET_KEY must be a random value of at least 32 characters; run 'ptp init' to create one"
            )
        return self

    @property
    def guessable_secret(self) -> bool:
        """Possible in `dev` only. The key that signs jobs for lab agents is derived from this secret."""
        return _guessable(self.secret_key.get_secret_value())

    @property
    def secure_cookies(self) -> bool:
        return self.env != "dev"

    @property
    def host_list(self) -> list[str]:
        return [h.strip() for h in self.allowed_hosts.split(",") if h.strip()]

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()

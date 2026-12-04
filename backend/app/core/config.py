from functools import lru_cache
from typing import Annotated

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="LONEWOLF_", extra="ignore")

    environment: str = "development"
    app_name: str = "LONEWOLF OSINT"
    api_v1_prefix: str = "/api/v1"

    database_url: str = "postgresql+asyncpg://lonewolf:CHANGE_ME@localhost:5432/lonewolf"
    redis_url: str = "redis://localhost:6379/0"

    jwt_secret: str = Field(default="", min_length=32)
    jwt_algorithm: str = "HS256"
    access_token_minutes: int = 10

    session_idle_hours: int = 12
    session_absolute_days: int = 7
    refresh_token_days: int = 7

    cookie_secure: bool = False
    # NoDecode: env values are comma-separated strings handled by
    # split_origins, not JSON.
    allowed_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://localhost:3000"]
    )
    # IPs allowed to set X-Forwarded-For (e.g. the Nginx container address).
    # Empty by default: without a trusted proxy the direct peer is always
    # used and forwarded headers are ignored.
    trusted_proxies: Annotated[list[str], NoDecode] = Field(default_factory=list)

    bootstrap_admin_email: str | None = None
    bootstrap_admin_password: str | None = None

    login_rate_limit_ip: int = 10
    login_rate_limit_ip_window_s: int = 300
    login_rate_limit_user: int = 5
    login_rate_limit_user_window_s: int = 900

    log_level: str = "INFO"

    @field_validator("allowed_origins", "trusted_proxies", mode="before")
    @classmethod
    def split_origins(cls, v: object) -> object:
        if isinstance(v, str):
            return [o.strip() for o in v.split(",") if o.strip()]
        return v

    @model_validator(mode="after")
    def enforce_secure_cookies_in_production(self) -> "Settings":
        if self.environment == "production" and not self.cookie_secure:
            raise ValueError(
                "LONEWOLF_COOKIE_SECURE must be true when LONEWOLF_ENVIRONMENT=production"
            )
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()

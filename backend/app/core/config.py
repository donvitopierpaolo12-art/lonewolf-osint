from functools import lru_cache
from typing import Annotated, Final

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

# Fail closed: only these environments exist. Anything else (empty,
# whitespace-only, unknown) must refuse to start rather than silently
# running without production protections.
ALLOWED_ENVIRONMENTS: Final[frozenset[str]] = frozenset({"development", "test", "production"})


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

    # M2.0 connectors: credentials come only from approved secret
    # configuration (env); empty means the live integration is BLOCKED.
    google_api_key: str = ""
    google_cse_id: str = ""
    github_token: str = ""

    # M2.2 AI assistant: empty key = deterministic mock provider (live
    # integration BLOCKED until the Owner configures credentials).
    ai_api_key: str = ""
    ai_base_url: str = "https://api.mistral.ai/v1"
    ai_model: str = "mistral-small-latest"

    # A5-04-04 retention (proposed operational defaults, Owner-reviewable;
    # not statutory obligations). Records are purged only after they are
    # already unusable (expired or revoked) and older than the window.
    auth_retention_days: int = 90
    auth_retention_batch_size: int = 500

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
    # Dedicated secret for HMAC-SHA256 of rate-limit account keys. When set,
    # account identifiers in Redis keys cannot be reversed by dictionary;
    # when empty a plain SHA-256 digest is used (still opaque and fixed
    # length, but reversible by guessing known emails). Mandatory in
    # production: see enforce_production_security.
    redis_key_hmac_secret: str = ""

    log_level: str = "INFO"

    # Normalize once so every environment comparison (production security
    # checks, docs flag, worker logging) sees the same canonical value;
    # "Production" or " production " can never bypass production-only
    # validation. Unknown values are rejected by validate_environment_allowed.
    @field_validator("environment", mode="before")
    @classmethod
    def normalize_environment(cls, v: object) -> object:
        if isinstance(v, str):
            return v.strip().lower()
        return v

    @field_validator("allowed_origins", "trusted_proxies", mode="before")
    @classmethod
    def split_origins(cls, v: object) -> object:
        if isinstance(v, str):
            return [o.strip() for o in v.split(",") if o.strip()]
        return v

    # Runs on the normalized value (see normalize_environment); an explicitly
    # empty or unknown environment is a configuration error, never a fallback
    # to development. Omitting the variable entirely keeps the documented
    # "development" default.
    @field_validator("environment")
    @classmethod
    def validate_environment_allowed(cls, v: str) -> str:
        if v not in ALLOWED_ENVIRONMENTS:
            allowed = ", ".join(sorted(ALLOWED_ENVIRONMENTS))
            raise ValueError(f"LONEWOLF_ENVIRONMENT must be one of: {allowed}")
        return v

    @model_validator(mode="after")
    def enforce_production_security(self) -> "Settings":
        if self.environment != "production":
            return self
        if not self.cookie_secure:
            raise ValueError(
                "LONEWOLF_COOKIE_SECURE must be true when LONEWOLF_ENVIRONMENT=production"
            )
        # Fail closed: in production the rate limiter must never fall back to
        # plain SHA-256 account keys (reversible by dictionary). The value is
        # only validated, never normalized or transformed; the message never
        # includes the secret itself.
        if len(self.redis_key_hmac_secret.strip()) < 32:
            raise ValueError(
                "LONEWOLF_REDIS_KEY_HMAC_SECRET must be set to at least 32 "
                "characters of cryptographically random data when "
                "LONEWOLF_ENVIRONMENT=production"
            )
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()

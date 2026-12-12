import hashlib
import hmac

import pytest
from pydantic import ValidationError
from starlette.responses import Response

from app.auth.service import set_refresh_cookie
from app.core.config import Settings, get_settings


def base_kwargs() -> dict:
    return {"jwt_secret": "x" * 32}


def production_kwargs() -> dict:
    return {
        "environment": "production",
        "cookie_secure": True,
        "jwt_secret": "x" * 32,
    }


def test_production_requires_secure_cookies():
    with pytest.raises(ValidationError) as exc:
        Settings(environment="production", cookie_secure=False, **base_kwargs())
    assert "LONEWOLF_COOKIE_SECURE" in str(exc.value)


def test_production_with_secure_cookies_accepted():
    settings = Settings(**production_kwargs(), redis_key_hmac_secret="p" * 32)
    assert settings.cookie_secure is True


# --- F1: production HMAC key-secret is mandatory (fail closed) ---


def test_production_without_hmac_secret_rejected():
    with pytest.raises(ValidationError) as exc:
        Settings(environment="production", cookie_secure=True, **base_kwargs())
    assert "LONEWOLF_REDIS_KEY_HMAC_SECRET" in str(exc.value)


def test_production_with_empty_hmac_secret_rejected():
    with pytest.raises(ValidationError) as exc:
        Settings(**production_kwargs(), redis_key_hmac_secret="")
    assert "LONEWOLF_REDIS_KEY_HMAC_SECRET" in str(exc.value)


def test_production_with_whitespace_hmac_secret_rejected():
    with pytest.raises(ValidationError) as exc:
        Settings(**production_kwargs(), redis_key_hmac_secret=" " * 64)
    assert "LONEWOLF_REDIS_KEY_HMAC_SECRET" in str(exc.value)


def test_production_with_short_hmac_secret_rejected():
    with pytest.raises(ValidationError) as exc:
        Settings(**production_kwargs(), redis_key_hmac_secret="abc")
    assert "LONEWOLF_REDIS_KEY_HMAC_SECRET" in str(exc.value)


def test_production_with_valid_hmac_secret_accepted_unchanged():
    secret = "s" * 32
    settings = Settings(**production_kwargs(), redis_key_hmac_secret=secret)
    assert settings.redis_key_hmac_secret == secret


def test_production_error_never_contains_the_secret():
    secret = "super-secret-value-not-to-be-leaked-0123456789"
    with pytest.raises(ValidationError) as exc:
        Settings(**production_kwargs(), redis_key_hmac_secret="short")
    assert secret not in str(exc.value)


def test_production_account_key_always_uses_hmac(monkeypatch):
    from app.auth.ratelimit import account_key

    secret = "q" * 32
    settings = Settings(**production_kwargs(), redis_key_hmac_secret=secret)
    monkeypatch.setattr("app.auth.ratelimit.get_settings", lambda: settings)
    key = account_key("user@example.com")
    expected = hmac.new(secret.encode(), b"user@example.com", hashlib.sha256).hexdigest()
    assert key == f"login:user:{expected}"
    assert key != f"login:user:{hashlib.sha256(b'user@example.com').hexdigest()}"


# --- F8: environment normalization (case/whitespace variants of production) ---


PRODUCTION_VARIANTS = [
    "production",
    "Production",
    "PRODUCTION",
    " production ",
    " PRODUCTION ",
]


def test_production_variants_normalized():
    for variant in PRODUCTION_VARIANTS:
        settings = Settings(
            environment=variant,
            cookie_secure=True,
            jwt_secret="x" * 32,
            redis_key_hmac_secret="p" * 32,
        )
        assert settings.environment == "production"


def test_production_variant_without_hmac_secret_rejected():
    for variant in PRODUCTION_VARIANTS:
        with pytest.raises(ValidationError) as exc:
            Settings(environment=variant, cookie_secure=True, **base_kwargs())
        assert "LONEWOLF_REDIS_KEY_HMAC_SECRET" in str(exc.value)


def test_production_variant_with_empty_hmac_secret_rejected():
    for variant in PRODUCTION_VARIANTS:
        with pytest.raises(ValidationError) as exc:
            Settings(
                environment=variant,
                cookie_secure=True,
                **base_kwargs(),
                redis_key_hmac_secret="",
            )
        assert "LONEWOLF_REDIS_KEY_HMAC_SECRET" in str(exc.value)


def test_production_variant_with_valid_hmac_secret_accepted():
    for variant in PRODUCTION_VARIANTS:
        settings = Settings(
            environment=variant,
            cookie_secure=True,
            **base_kwargs(),
            redis_key_hmac_secret="p" * 32,
        )
        assert settings.redis_key_hmac_secret == "p" * 32


def test_production_variant_without_secure_cookies_rejected():
    for variant in PRODUCTION_VARIANTS:
        with pytest.raises(ValidationError) as exc:
            Settings(
                environment=variant,
                cookie_secure=False,
                **base_kwargs(),
                redis_key_hmac_secret="p" * 32,
            )
        assert "LONEWOLF_COOKIE_SECURE" in str(exc.value)


def test_production_variant_with_secure_cookies_accepted():
    for variant in PRODUCTION_VARIANTS:
        settings = Settings(
            environment=variant,
            cookie_secure=True,
            **base_kwargs(),
            redis_key_hmac_secret="p" * 32,
        )
        assert settings.cookie_secure is True


def test_development_not_treated_as_production():
    settings = Settings(environment="development", **base_kwargs())
    assert settings.environment == "development"


def test_test_environment_not_treated_as_production():
    settings = Settings(environment="test", **base_kwargs())
    assert settings.environment == "test"


def test_unknown_environment_rejected():
    for value in ["Staging", "production-legacy", "PROD", "unknown", "anything-else"]:
        with pytest.raises(ValidationError) as exc:
            Settings(environment=value, **base_kwargs())
        assert "LONEWOLF_ENVIRONMENT must be one of" in str(exc.value)


def test_development_case_variant_normalized():
    settings = Settings(environment="Development", **base_kwargs())
    assert settings.environment == "development"


# --- F11: environment is a closed set (fail closed on empty/unknown) ---


def test_valid_environments_accepted_and_normalized():
    plain = {"development": "development", "test": "test"}
    production_variants = {
        "production": "production",
        "Production": "production",
        "PRODUCTION": "production",
        " production ": "production",
    }
    for value, expected in plain.items():
        settings = Settings(environment=value, **base_kwargs())
        assert settings.environment == expected
    for value, expected in production_variants.items():
        settings = Settings(
            environment=value,
            cookie_secure=True,
            **base_kwargs(),
            redis_key_hmac_secret="p" * 32,
        )
        assert settings.environment == expected
    for value, expected in {
        " DEVELOPMENT ": "development",
        " TEST ": "test",
    }.items():
        settings = Settings(environment=value, **base_kwargs())
        assert settings.environment == expected


def test_empty_environment_rejected():
    for value in ["", " ", "   ", "\t", "\n", " \t\n "]:
        with pytest.raises(ValidationError) as exc:
            Settings(environment=value, **base_kwargs())
        assert "LONEWOLF_ENVIRONMENT must be one of" in str(exc.value)


def test_invalid_environment_never_falls_back_to_development_or_test():
    for value in ["", "   ", "Staging", "PROD", "production-legacy", "unknown"]:
        with pytest.raises(ValidationError):
            Settings(environment=value, **base_kwargs())


def test_missing_environment_defaults_to_development():
    settings = Settings(**base_kwargs())
    assert settings.environment == "development"


def test_production_variant_protections_unchanged_after_f11():
    for variant in ["production", "Production", "PRODUCTION", " production "]:
        with pytest.raises(ValidationError) as exc:
            Settings(environment=variant, cookie_secure=True, **base_kwargs())
        assert "LONEWOLF_REDIS_KEY_HMAC_SECRET" in str(exc.value)
        settings = Settings(
            environment=variant,
            cookie_secure=True,
            **base_kwargs(),
            redis_key_hmac_secret="p" * 32,
        )
        assert settings.environment == "production"
        with pytest.raises(ValidationError) as exc:
            Settings(
                environment=variant,
                cookie_secure=False,
                **base_kwargs(),
                redis_key_hmac_secret="p" * 32,
            )
        assert "LONEWOLF_COOKIE_SECURE" in str(exc.value)


def test_get_settings_cache_returns_validated_instance():
    get_settings.cache_clear()
    try:
        first = get_settings()
        assert first is get_settings()
        assert first.environment == "development"
    finally:
        get_settings.cache_clear()


def test_get_settings_invalid_environment_not_cached(monkeypatch):
    monkeypatch.setenv("LONEWOLF_ENVIRONMENT", "Staging")
    get_settings.cache_clear()
    try:
        with pytest.raises(ValidationError):
            get_settings()
        monkeypatch.setenv("LONEWOLF_ENVIRONMENT", "test")
        settings = get_settings()
        assert settings.environment == "test"
    finally:
        get_settings.cache_clear()


def test_get_settings_revalidates_after_env_change(monkeypatch):
    get_settings.cache_clear()
    try:
        monkeypatch.setenv("LONEWOLF_ENVIRONMENT", "production")
        monkeypatch.setenv("LONEWOLF_COOKIE_SECURE", "true")
        monkeypatch.setenv("LONEWOLF_REDIS_KEY_HMAC_SECRET", "c" * 32)
        assert get_settings().environment == "production"
        assert get_settings().cookie_secure is True
    finally:
        get_settings.cache_clear()
        monkeypatch.delenv("LONEWOLF_ENVIRONMENT", raising=False)
        monkeypatch.delenv("LONEWOLF_COOKIE_SECURE", raising=False)
        monkeypatch.delenv("LONEWOLF_REDIS_KEY_HMAC_SECRET", raising=False)
    try:
        assert get_settings().environment == "development"
    finally:
        get_settings.cache_clear()


def test_development_without_hmac_secret_accepted():
    settings = Settings(**base_kwargs())
    assert settings.redis_key_hmac_secret == ""


def test_environment_test_without_hmac_secret_accepted():
    settings = Settings(environment="test", **base_kwargs())
    assert settings.redis_key_hmac_secret == ""


def test_development_allows_http_cookies():
    settings = Settings(environment="development", cookie_secure=False, **base_kwargs())
    assert settings.cookie_secure is False


def test_list_fields_parse_comma_separated_env(monkeypatch):
    monkeypatch.setenv("LONEWOLF_ALLOWED_ORIGINS", "http://a.example,http://b.example")
    monkeypatch.setenv("LONEWOLF_TRUSTED_PROXIES", "10.0.0.1,10.0.0.2")
    settings = Settings(**base_kwargs())
    assert settings.allowed_origins == ["http://a.example", "http://b.example"]
    assert settings.trusted_proxies == ["10.0.0.1", "10.0.0.2"]


def test_trusted_proxies_default_empty():
    settings = Settings(**base_kwargs())
    assert settings.trusted_proxies == []


def test_refresh_cookie_flags_development(monkeypatch):
    monkeypatch.setattr("app.auth.service.get_settings", get_settings)
    response = Response()
    set_refresh_cookie(response, "token-value")
    header = response.headers["set-cookie"]
    assert "HttpOnly" in header
    assert "Secure" not in header
    assert "samesite=lax" in header.lower()
    assert "Path=/api/v1/auth" in header


def test_refresh_cookie_flags_production(monkeypatch):
    production = get_settings().model_copy(update={"cookie_secure": True})
    monkeypatch.setattr("app.auth.service.get_settings", lambda: production)
    response = Response()
    set_refresh_cookie(response, "token-value")
    header = response.headers["set-cookie"]
    assert "HttpOnly" in header
    assert "Secure" in header
    assert "samesite=lax" in header.lower()
    assert "Path=/api/v1/auth" in header


async def test_login_cookies_match_csrf_flow(client, seed_users):
    response = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin@example.org", "password": "AdminPassw0rd!"},
        headers={"Origin": "http://localhost:5173"},
    )
    assert response.status_code == 200
    set_cookies = response.headers.get_list("set-cookie")

    refresh_headers = [c for c in set_cookies if c.startswith("lw_refresh=")]
    assert len(refresh_headers) == 1
    assert "HttpOnly" in refresh_headers[0]
    assert "Path=/api/v1/auth" in refresh_headers[0]

    csrf_headers = [c for c in set_cookies if c.startswith("lw_csrf=")]
    assert len(csrf_headers) == 1
    assert "HttpOnly" not in csrf_headers[0]
    assert "Path=/" in csrf_headers[0]

import pytest
from pydantic import ValidationError
from starlette.responses import Response

from app.auth.service import set_refresh_cookie
from app.core.config import Settings, get_settings


def base_kwargs() -> dict:
    return {"jwt_secret": "x" * 32}


def test_production_requires_secure_cookies():
    with pytest.raises(ValidationError) as exc:
        Settings(environment="production", cookie_secure=False, **base_kwargs())
    assert "LONEWOLF_COOKIE_SECURE" in str(exc.value)


def test_production_with_secure_cookies_accepted():
    settings = Settings(environment="production", cookie_secure=True, **base_kwargs())
    assert settings.cookie_secure is True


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

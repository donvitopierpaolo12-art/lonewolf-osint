import pytest
from starlette.requests import Request

from app.auth.origin import parse_origin, validate_origin
from app.core.errors import ForbiddenError

TEST_ORIGIN = "http://localhost:5173"


def make_request(headers: dict[str, str]) -> Request:
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/auth/login",
        "headers": [
            (key.lower().encode(), value.encode()) for key, value in headers.items()
        ],
        "query_string": b"",
    }
    return Request(scope)


def test_parse_origin_extracts_scheme_host_port():
    assert parse_origin("http://localhost:5173") == ("http", "localhost", 5173)
    assert parse_origin("https://example.com/path?q=1") == ("https", "example.com", 443)
    assert parse_origin("http://example.com:8080") == ("http", "example.com", 8080)


def test_parse_origin_rejects_malformed():
    assert parse_origin("not a url") is None
    assert parse_origin("ftp://example.com") is None
    assert parse_origin("http://") is None


def test_validate_origin_accepts_allowed_origin():
    request = make_request({"Origin": TEST_ORIGIN})
    assert validate_origin(request) == TEST_ORIGIN


def test_validate_origin_rejects_unauthorized_origin():
    with pytest.raises(ForbiddenError):
        validate_origin(make_request({"Origin": "http://evil.example"}))


def test_validate_origin_rejects_lookalike_domain():
    with pytest.raises(ForbiddenError):
        validate_origin(make_request({"Origin": "http://localhost:5173.evil.com"}))


def test_validate_origin_accepts_allowed_referer():
    request = make_request({"Referer": f"{TEST_ORIGIN}/login"})
    assert validate_origin(request) == f"{TEST_ORIGIN}/login"


def test_validate_origin_rejects_spoofed_hostname_referer():
    with pytest.raises(ForbiddenError):
        validate_origin(make_request({"Referer": "http://evil-localhost:5173/login"}))


def test_validate_origin_rejects_different_port_referer():
    with pytest.raises(ForbiddenError):
        validate_origin(make_request({"Referer": "http://localhost:6173/login"}))


def test_validate_origin_rejects_malformed_referer():
    with pytest.raises(ForbiddenError):
        validate_origin(make_request({"Referer": "::::"}))


def test_validate_origin_requires_origin_or_referer():
    with pytest.raises(ForbiddenError):
        validate_origin(make_request({}))


async def test_login_with_unauthorized_origin_rejected(client, seed_users):
    response = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin@example.org", "password": "AdminPassw0rd!"},
        headers={"Origin": "http://evil.example"},
    )
    assert response.status_code == 403

import logging

import pytest
from starlette.requests import Request

from app.auth.ratelimit import UNAVAILABLE_MESSAGE, check_login_rate_limit
from app.core.errors import AppError


def make_request(ip: str = "1.2.3.4") -> Request:
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/auth/login",
        "headers": [],
        "query_string": b"",
        "client": (ip, 12345),
    }
    return Request(scope)


async def test_rate_limit_allows_under_limit(fake_rate_limit_redis):
    for i in range(5):
        await check_login_rate_limit(make_request(), f"user{i}@example.org")
    assert fake_rate_limit_redis.counters["login:ip:1.2.3.4"] == 5
    assert fake_rate_limit_redis.counters["login:user:user0@example.org"] == 1


async def test_rate_limit_ip_exceeded(fake_rate_limit_redis):
    for i in range(10):
        await check_login_rate_limit(make_request(), f"user{i}@example.org")
    with pytest.raises(AppError) as exc:
        await check_login_rate_limit(make_request(), "another@example.org")
    assert exc.value.status_code == 429


async def test_rate_limit_user_exceeded(fake_rate_limit_redis):
    for i in range(5):
        await check_login_rate_limit(make_request(f"10.0.0.{i}"), "target@example.org")
    with pytest.raises(AppError) as exc:
        await check_login_rate_limit(make_request("10.0.0.99"), "target@example.org")
    assert exc.value.status_code == 429


async def test_rate_limit_fails_closed_when_redis_unreachable(monkeypatch):
    import app.auth.ratelimit as ratelimit

    def raise_down():
        raise ConnectionError("redis unreachable")

    monkeypatch.setattr(ratelimit, "get_redis", raise_down)
    with pytest.raises(AppError) as exc:
        await check_login_rate_limit(make_request(), "user@example.org")
    assert exc.value.status_code == 503
    assert exc.value.detail == UNAVAILABLE_MESSAGE


async def test_rate_limit_fails_closed_on_incr_error(fake_rate_limit_redis):
    fake_rate_limit_redis.fail_on_incr = True
    with pytest.raises(AppError) as exc:
        await check_login_rate_limit(make_request(), "user@example.org")
    assert exc.value.status_code == 503


async def test_rate_limit_counters_not_reset_on_error(fake_rate_limit_redis):
    await check_login_rate_limit(make_request(), "user@example.org")
    fake_rate_limit_redis.fail_on_incr = True
    with pytest.raises(AppError):
        await check_login_rate_limit(make_request(), "user@example.org")
    assert fake_rate_limit_redis.counters["login:user:user@example.org"] == 1
    assert fake_rate_limit_redis.counters["login:ip:1.2.3.4"] == 1

    fake_rate_limit_redis.fail_on_incr = False
    await check_login_rate_limit(make_request(), "user@example.org")
    assert fake_rate_limit_redis.counters["login:user:user@example.org"] == 2


async def test_rate_limit_does_not_log_credentials(caplog, fake_rate_limit_redis):
    with caplog.at_level(logging.DEBUG, logger="app.auth.ratelimit"):
        await check_login_rate_limit(make_request(), "secret.user@example.org")
        fake_rate_limit_redis.fail_on_incr = True
        with pytest.raises(AppError):
            await check_login_rate_limit(make_request(), "secret.user@example.org")
    text = " ".join(record.getMessage() for record in caplog.records)
    assert "secret.user" not in text
    assert "password" not in text.lower()


async def test_login_refused_when_rate_limiter_down(client, seed_users, monkeypatch):
    import app.auth.ratelimit as ratelimit

    def raise_down():
        raise ConnectionError("redis down")

    monkeypatch.setattr(ratelimit, "get_redis", raise_down)
    response = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin@example.org", "password": "AdminPassw0rd!"},
        headers={"Origin": "http://localhost:5173"},
    )
    assert response.status_code == 503
    assert response.json()["detail"] == UNAVAILABLE_MESSAGE
    assert "admin@example.org" not in response.text


async def test_login_429_after_user_limit(client, seed_users):
    for _ in range(5):
        response = await client.post(
            "/api/v1/auth/login",
            json={"email": "admin@example.org", "password": "WrongPass!"},
            headers={"Origin": "http://localhost:5173"},
        )
        assert response.status_code == 401
    response = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin@example.org", "password": "AdminPassw0rd!"},
        headers={"Origin": "http://localhost:5173"},
    )
    assert response.status_code == 429

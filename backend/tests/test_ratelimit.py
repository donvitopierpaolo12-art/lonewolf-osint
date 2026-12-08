import logging

import pytest
from starlette.requests import Request

from app.auth.ratelimit import (
    UNAVAILABLE_MESSAGE,
    account_key,
    check_login_rate_limit,
    record_failed_login,
)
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
    for _ in range(5):
        await check_login_rate_limit(make_request(), "user@example.org")
    assert fake_rate_limit_redis.counters["login:ip:1.2.3.4"] == 5


async def test_check_never_touches_account_counter(fake_rate_limit_redis):
    await check_login_rate_limit(make_request(), "user@example.org")
    user_keys = [k for k in fake_rate_limit_redis.counters if k.startswith("login:user:")]
    assert user_keys == []


async def test_ip_limit_blocks_after_threshold(fake_rate_limit_redis):
    for i in range(10):
        await check_login_rate_limit(make_request(), f"user{i}@example.org")
    with pytest.raises(AppError) as exc:
        await check_login_rate_limit(make_request(), "another@example.org")
    assert exc.value.status_code == 429


async def test_account_failures_block_check_across_ips(fake_rate_limit_redis):
    for i in range(5):
        await check_login_rate_limit(make_request(f"10.0.0.{i}"), "target@example.org")
        await record_failed_login("target@example.org")
    with pytest.raises(AppError) as exc:
        await check_login_rate_limit(make_request("10.0.0.99"), "target@example.org")
    assert exc.value.status_code == 429


async def test_account_key_normalizes_case_and_whitespace():
    assert account_key("  User@Example.COM ") == account_key("user@example.com")


async def test_account_key_is_opaque_and_fixed_length():
    key = account_key("user@example.com")
    assert key.startswith("login:user:")
    assert "user@example.com" not in key
    assert len(key) == len("login:user:") + 64
    assert account_key("user@example.com") == key


async def test_account_key_hmac_with_dedicated_secret(monkeypatch):
    from app.core.config import get_settings

    plain = account_key("user@example.com")
    monkeypatch.setattr(get_settings(), "redis_key_hmac_secret", "unit-test-secret")
    keyed = account_key("user@example.com")
    assert keyed != plain
    assert keyed == account_key("USER@example.com")
    assert "user@example.com" not in keyed


async def test_record_failed_login_increments_atomically_with_ttl(fake_rate_limit_redis):
    await record_failed_login("User@Example.ORG")
    await record_failed_login("user@example.org")
    key = account_key("user@example.org")
    assert fake_rate_limit_redis.counters[key] == 2
    assert fake_rate_limit_redis.ttls[key] == 900


async def test_record_failed_login_never_permament_key(fake_rate_limit_redis):
    await record_failed_login("user@example.org")
    key = account_key("user@example.org")
    assert fake_rate_limit_redis.ttls.get(key) is not None
    assert fake_rate_limit_redis.ttls[key] > 0


async def test_record_failed_login_error_is_swallowed_and_logged(
    fake_rate_limit_redis, caplog
):
    fake_rate_limit_redis.fail_on_incr = True
    with caplog.at_level(logging.WARNING, logger="app.auth.ratelimit"):
        await record_failed_login("user@example.org")
    assert "failed login" in " ".join(r.getMessage() for r in caplog.records)


async def test_rate_limit_fails_closed_when_redis_unreachable(monkeypatch):
    import app.auth.ratelimit as ratelimit

    def raise_down():
        raise ConnectionError("redis unreachable")

    monkeypatch.setattr(ratelimit, "get_redis", raise_down)
    with pytest.raises(AppError) as exc:
        await check_login_rate_limit(make_request(), "user@example.org")
    assert exc.value.status_code == 503
    assert exc.value.detail == UNAVAILABLE_MESSAGE


async def test_rate_limit_fails_closed_on_script_error(fake_rate_limit_redis):
    fake_rate_limit_redis.fail_on_incr = True
    with pytest.raises(AppError) as exc:
        await check_login_rate_limit(make_request(), "user@example.org")
    assert exc.value.status_code == 503


async def test_rate_limit_counters_not_reset_on_error(fake_rate_limit_redis):
    await record_failed_login("user@example.org")
    fake_rate_limit_redis.fail_on_incr = True
    with pytest.raises(AppError):
        await check_login_rate_limit(make_request(), "user@example.org")
    assert fake_rate_limit_redis.counters[account_key("user@example.org")] == 1

    fake_rate_limit_redis.fail_on_incr = False
    await check_login_rate_limit(make_request(), "user@example.org")
    assert fake_rate_limit_redis.counters[account_key("user@example.org")] == 1


async def test_rate_limit_does_not_log_credentials(caplog, fake_rate_limit_redis):
    with caplog.at_level(logging.DEBUG, logger="app.auth.ratelimit"):
        await check_login_rate_limit(make_request(), "secret.user@example.org")
        fake_rate_limit_redis.fail_on_incr = True
        with pytest.raises(AppError):
            await check_login_rate_limit(make_request(), "secret.user@example.org")
        await record_failed_login("secret.user@example.org")
    text = " ".join(record.getMessage() for record in caplog.records)
    assert "secret.user" not in text
    assert "password" not in text.lower()


async def test_failure_counter_expires_at_window_end(fake_rate_limit_redis):
    for _ in range(5):
        await record_failed_login("user@example.org")
    with pytest.raises(AppError) as exc:
        await check_login_rate_limit(make_request("10.9.9.9"), "user@example.org")
    assert exc.value.status_code == 429

    fake_rate_limit_redis.counters.clear()
    fake_rate_limit_redis.ttls.clear()

    await check_login_rate_limit(make_request("10.9.9.9"), "user@example.org")


async def test_concurrent_failed_logins_count_exactly(fake_rate_limit_redis):
    import asyncio

    await asyncio.gather(
        *(record_failed_login("user@example.org") for _ in range(10))
    )
    assert fake_rate_limit_redis.counters[account_key("user@example.org")] == 10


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


async def test_login_429_after_user_failure_limit(client, seed_users):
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

import pytest
from starlette.requests import Request

from app.auth.clientip import get_client_ip
from app.auth.ratelimit import check_login_rate_limit
from app.core.config import get_settings
from tests.conftest import TEST_ORIGIN

TRUSTED_PROXY = "172.28.0.10"


def make_request(ip: str = "1.2.3.4", xff: str | None = None) -> Request:
    headers = []
    if xff is not None:
        headers.append((b"x-forwarded-for", xff.encode()))
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/auth/login",
        "headers": headers,
        "query_string": b"",
        "client": (ip, 12345),
    }
    return Request(scope)


@pytest.fixture
def trusted_proxy(monkeypatch):
    import app.auth.clientip as clientip

    settings = get_settings().model_copy(update={"trusted_proxies": [TRUSTED_PROXY]})
    monkeypatch.setattr(clientip, "get_settings", lambda: settings)


async def test_two_users_via_proxy_get_distinct_ips(trusted_proxy, fake_rate_limit_redis):
    await check_login_rate_limit(
        make_request(TRUSTED_PROXY, "1.2.3.4, 172.28.0.10"), "a@example.org"
    )
    await check_login_rate_limit(
        make_request(TRUSTED_PROXY, "5.6.7.8, 172.28.0.10"), "b@example.org"
    )
    assert fake_rate_limit_redis.counters["login:ip:1.2.3.4"] == 1
    assert fake_rate_limit_redis.counters["login:ip:5.6.7.8"] == 1


async def test_same_ip_shares_counter(trusted_proxy, fake_rate_limit_redis):
    for _ in range(3):
        await check_login_rate_limit(
            make_request(TRUSTED_PROXY, "1.2.3.4, 172.28.0.10"), "a@example.org"
        )
    assert fake_rate_limit_redis.counters["login:ip:1.2.3.4"] == 3
    assert "login:ip:172.28.0.10" not in fake_rate_limit_redis.counters


async def test_client_cannot_spoof_ip_header(fake_rate_limit_redis):
    xff = "1.2.3.4, 172.28.0.10"
    assert get_client_ip(make_request("9.9.9.9", xff)) == "9.9.9.9"
    await check_login_rate_limit(make_request("9.9.9.9", xff), "a@example.org")
    assert fake_rate_limit_redis.counters["login:ip:9.9.9.9"] == 1
    assert "login:ip:1.2.3.4" not in fake_rate_limit_redis.counters


async def test_unauthorized_proxy_cannot_influence_ip(trusted_proxy):
    xff = "6.6.6.6, 172.28.0.10"
    assert get_client_ip(make_request("10.9.9.9", xff)) == "10.9.9.9"


async def test_direct_requests_respect_trust_model(trusted_proxy):
    assert get_client_ip(make_request(TRUSTED_PROXY)) == TRUSTED_PROXY
    assert get_client_ip(make_request(TRUSTED_PROXY, "172.28.0.10")) == TRUSTED_PROXY
    assert get_client_ip(make_request("7.7.7.7", "8.8.8.8")) == "7.7.7.7"
    assert get_client_ip(make_request(TRUSTED_PROXY, "not-an-ip")) == TRUSTED_PROXY
    assert get_client_ip(make_request(TRUSTED_PROXY, "9.9.9.9")) == "9.9.9.9"


async def test_rate_limiter_repairs_permanent_keys(fake_rate_limit_redis):
    key = "login:ip:1.2.3.4"
    fake_rate_limit_redis.counters[key] = 5
    fake_rate_limit_redis.ttls[key] = None

    await check_login_rate_limit(make_request(), "a@example.org")

    assert fake_rate_limit_redis.ttls[key] == get_settings().login_rate_limit_ip_window_s


async def test_login_via_trusted_proxy_uses_forwarded_ips(
    client, seed_users, monkeypatch, fake_rate_limit_redis
):
    import app.auth.clientip as clientip

    settings = get_settings().model_copy(
        update={"trusted_proxies": ["127.0.0.1", TRUSTED_PROXY]}
    )
    monkeypatch.setattr(clientip, "get_settings", lambda: settings)

    first_ip_headers = {
        "Origin": TEST_ORIGIN,
        "X-Forwarded-For": f"203.0.113.5, {TRUSTED_PROXY}",
    }
    response = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin@example.org", "password": "AdminPassw0rd!"},
        headers=first_ip_headers,
    )
    assert response.status_code == 200

    other_ip_headers = {
        "Origin": TEST_ORIGIN,
        "X-Forwarded-For": f"203.0.113.9, {TRUSTED_PROXY}",
    }
    response = await client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@example.org", "password": "AnalystPassw0rd!"},
        headers=other_ip_headers,
    )
    assert response.status_code == 200

    assert fake_rate_limit_redis.counters["login:ip:203.0.113.5"] == 1
    assert fake_rate_limit_redis.counters["login:ip:203.0.113.9"] == 1
    assert "login:ip:127.0.0.1" not in fake_rate_limit_redis.counters

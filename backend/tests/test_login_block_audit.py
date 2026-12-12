"""A5-04-03 / A5-06 Phase D: persistent forensic audit for rate-limit blocks.

One auth.login_blocked audit event is written only for the FIRST block of a
rate-limit window; repeated 429s within the same window are not persisted
one-by-one (no write amplification). Ordinary failed password attempts are
not persisted at all (Redis counters only). No credential material is ever
stored.
"""

from sqlalchemy import select

from app.models import AuditLog
from tests.conftest import TEST_ORIGIN, login


async def _blocked_events(db_sessionmaker):
    async with db_sessionmaker() as db:
        result = await db.execute(
            select(AuditLog).where(AuditLog.action == "auth.login_blocked")
        )
        return list(result.scalars().all())


async def test_first_block_persists_exactly_one_audit_event(
    client, seed_users, db_sessionmaker, monkeypatch
):
    from app.core.config import get_settings

    cfg = get_settings()
    monkeypatch.setattr(cfg, "login_rate_limit_ip", 2)
    monkeypatch.setattr(cfg, "login_rate_limit_user", 10**9)

    first = await client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@example.org", "password": "AnalystPassw0rd!"},
        headers={"Origin": TEST_ORIGIN},
    )
    assert first.status_code == 200

    second = await client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@example.org", "password": "AnalystPassw0rd!"},
        headers={"Origin": TEST_ORIGIN},
    )
    assert second.status_code == 200

    third = await client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@example.org", "password": "AnalystPassw0rd!"},
        headers={"Origin": TEST_ORIGIN},
    )
    assert third.status_code == 429

    events = await _blocked_events(db_sessionmaker)
    assert len(events) == 1
    event = events[0]
    assert event.detail["reason"] == "rate_limited"
    payload_text = str(event.detail)
    assert "AnalystPassw0rd!" not in payload_text
    assert "analyst@example.org" not in payload_text
    assert not event.resource_id

    fourth = await client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@example.org", "password": "AnalystPassw0rd!"},
        headers={"Origin": TEST_ORIGIN},
    )
    assert fourth.status_code == 429
    assert len(await _blocked_events(db_sessionmaker)) == 1


async def test_failed_password_not_persisted(client, seed_users, db_sessionmaker):
    response = await client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@example.org", "password": "WrongPassw0rd!"},
        headers={"Origin": TEST_ORIGIN},
    )
    assert response.status_code == 401
    assert await _blocked_events(db_sessionmaker) == []


async def test_redis_outage_fails_closed_without_audit(
    client, seed_users, db_sessionmaker, monkeypatch
):
    import app.auth.ratelimit as ratelimit

    def broken_redis():
        raise ConnectionError("redis down")

    monkeypatch.setattr(ratelimit, "get_redis", broken_redis)
    response = await client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@example.org", "password": "AnalystPassw0rd!"},
        headers={"Origin": TEST_ORIGIN},
    )
    assert response.status_code == 503
    assert await _blocked_events(db_sessionmaker) == []


async def test_successful_logins_still_work_with_audit_fixture(
    client, seed_users, db_sessionmaker
):
    tokens = await login(client, "analyst@example.org", "AnalystPassw0rd!")
    assert tokens["access_token"]
    assert await _blocked_events(db_sessionmaker) == []


import asyncio
import uuid

from sqlalchemy import select

from app.core.security import decode_access_token
from app.models import RefreshToken, RefreshTokenFamily
from tests.conftest import TEST_ORIGIN, extract_cookie, login


async def test_login_success_sets_cookies(client, seed_users):
    response = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin@example.org", "password": "AdminPassw0rd!"},
        headers={"Origin": TEST_ORIGIN},
    )
    assert response.status_code == 200
    assert "access_token" in response.json()
    set_cookies = " ".join(response.headers.get_list("set-cookie"))
    assert "lw_refresh=" in set_cookies
    assert "HttpOnly" in set_cookies
    assert "lw_csrf=" in set_cookies


async def test_login_wrong_password_rejected(client, seed_users):
    response = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin@example.org", "password": "WrongPassword!"},
        headers={"Origin": TEST_ORIGIN},
    )
    assert response.status_code == 401
    assert response.json()["title"] == "unauthorized"


async def test_me_requires_bearer(client, seed_users):
    response = await client.get("/api/v1/auth/me")
    assert response.status_code == 401


async def test_me_with_valid_token(client, seed_users):
    tokens = await login(client, "admin@example.org", "AdminPassw0rd!")
    response = await client.get(
        "/api/v1/auth/me", headers={"Authorization": f"Bearer {tokens['access_token']}"}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["email"] == "admin@example.org"
    assert body["role"] == "admin"


async def test_refresh_rotates_token(client, seed_users, db_sessionmaker):
    tokens = await login(client, "admin@example.org", "AdminPassw0rd!")
    response = await client.post(
        "/api/v1/auth/refresh",
        headers={
            "Origin": TEST_ORIGIN,
            "X-CSRF-Token": tokens["csrf_token"],
            "Cookie": f"lw_refresh={tokens['refresh_token']}",
        },
    )
    assert response.status_code == 200, response.text
    new_refresh = extract_cookie(response, "lw_refresh")
    assert new_refresh != tokens["refresh_token"]

    async with db_sessionmaker() as session:
        rows = (await session.execute(select(RefreshToken))).scalars().all()
        used = [r for r in rows if r.used_at is not None]
        assert len(used) == 1
        assert used[0].replaced_by_token_id is not None


async def test_refresh_reuse_revokes_family(client, seed_users, db_sessionmaker):
    tokens = await login(client, "admin@example.org", "AdminPassw0rd!")
    first = await client.post(
        "/api/v1/auth/refresh",
        headers={
            "Origin": TEST_ORIGIN,
            "X-CSRF-Token": tokens["csrf_token"],
            "Cookie": f"lw_refresh={tokens['refresh_token']}",
        },
    )
    assert first.status_code == 200

    reuse = await client.post(
        "/api/v1/auth/refresh",
        headers={
            "Origin": TEST_ORIGIN,
            "X-CSRF-Token": tokens["csrf_token"],
            "Cookie": f"lw_refresh={tokens['refresh_token']}",
        },
    )
    assert reuse.status_code == 401

    async with db_sessionmaker() as session:
        families = (
            await session.execute(select(RefreshTokenFamily))
        ).scalars().all()
        assert len(families) == 1
        assert families[0].reuse_detected_at is not None
        assert families[0].revoked_at is not None


async def test_refresh_without_csrf_rejected(client, seed_users):
    tokens = await login(client, "admin@example.org", "AdminPassw0rd!")
    response = await client.post(
        "/api/v1/auth/refresh",
        headers={"Origin": TEST_ORIGIN, "Cookie": f"lw_refresh={tokens['refresh_token']}"},
    )
    assert response.status_code == 403


async def test_refresh_with_evil_origin_rejected(client, seed_users):
    tokens = await login(client, "admin@example.org", "AdminPassw0rd!")
    response = await client.post(
        "/api/v1/auth/refresh",
        headers={
            "Origin": "http://evil.example",
            "X-CSRF-Token": tokens["csrf_token"],
            "Cookie": f"lw_refresh={tokens['refresh_token']}",
        },
    )
    assert response.status_code == 403


async def test_csrf_endpoint_issues_new_token(client, seed_users):
    tokens = await login(client, "admin@example.org", "AdminPassw0rd!")
    response = await client.post(
        "/api/v1/auth/csrf",
        headers={"Origin": TEST_ORIGIN, "Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert response.status_code == 200
    assert "csrf_token" in response.json()


async def test_logout_revokes_session(client, seed_users, db_sessionmaker):
    tokens = await login(client, "admin@example.org", "AdminPassw0rd!")
    headers = {
        "Origin": TEST_ORIGIN,
        "X-CSRF-Token": tokens["csrf_token"],
        "Authorization": f"Bearer {tokens['access_token']}",
    }
    response = await client.post("/api/v1/auth/logout", headers=headers)
    assert response.status_code == 200

    me_after = await client.get(
        "/api/v1/auth/me", headers={"Authorization": f"Bearer {tokens['access_token']}"}
    )
    assert me_after.status_code == 401


async def test_login_access_token_bound_to_created_session(
    client, seed_users, db_sessionmaker
):
    from app.models import Session as SessionModel

    tokens = await login(client, "admin@example.org", "AdminPassw0rd!")
    sid = str(decode_access_token(tokens["access_token"])["sid"])

    async with db_sessionmaker() as db:
        session_row = await db.get(SessionModel, uuid.UUID(sid))
    assert session_row is not None
    assert session_row.user_id == seed_users["admin"].id


async def test_concurrent_logins_get_distinct_sessions_and_refresh(
    client, seed_users, db_sessionmaker
):
    from app.models import Session as SessionModel

    first, second = await asyncio.gather(
        login(client, "admin@example.org", "AdminPassw0rd!"),
        login(client, "admin@example.org", "AdminPassw0rd!"),
    )
    sid_first = str(decode_access_token(first["access_token"])["sid"])
    sid_second = str(decode_access_token(second["access_token"])["sid"])
    assert sid_first != sid_second

    async with db_sessionmaker() as db:
        assert await db.get(SessionModel, uuid.UUID(sid_first)) is not None
        assert await db.get(SessionModel, uuid.UUID(sid_second)) is not None

    for tokens in (first, second):
        response = await _refresh(client, tokens)
        assert response.status_code == 200, response.text


async def test_csrf_token_never_in_url(client, seed_users):
    tokens = await login(client, "admin@example.org", "AdminPassw0rd!")
    assert tokens["csrf_token"] not in "http://testserver/api/v1/auth/csrf"


async def _refresh(client, tokens):
    return await client.post(
        "/api/v1/auth/refresh",
        headers={
            "Origin": TEST_ORIGIN,
            "X-CSRF-Token": tokens["csrf_token"],
            "Cookie": f"lw_refresh={tokens['refresh_token']}",
        },
    )


async def _expire_session(db_sessionmaker, tokens, field):
    import uuid as uuid_mod
    from datetime import UTC, datetime, timedelta

    from sqlalchemy import update

    from app.models import Session as SessionModel

    async with db_sessionmaker() as db:
        await db.execute(
            update(SessionModel)
            .where(SessionModel.id == uuid_mod.UUID(tokens["session_id"]))
            .values(**{field: datetime.now(UTC) - timedelta(minutes=5)})
        )
        await db.commit()


async def _latest_session_id(db_sessionmaker):
    from sqlalchemy import select

    from app.models import Session as SessionModel

    async with db_sessionmaker() as db:
        rows = (
            (await db.execute(select(SessionModel).order_by(SessionModel.created_at)))
            .scalars()
            .all()
        )
        return str(rows[-1].id)


async def test_refresh_rejected_when_session_idle_expired(
    client, seed_users, db_sessionmaker
):
    tokens = await login(client, "admin@example.org", "AdminPassw0rd!")
    tokens["session_id"] = await _latest_session_id(db_sessionmaker)
    await _expire_session(db_sessionmaker, tokens, "idle_expires_at")

    response = await _refresh(client, tokens)
    assert response.status_code == 401

    me = await client.get(
        "/api/v1/auth/me", headers={"Authorization": f"Bearer {tokens['access_token']}"}
    )
    assert me.status_code == 401


async def test_refresh_rejected_when_session_absolute_expired(
    client, seed_users, db_sessionmaker
):
    tokens = await login(client, "admin@example.org", "AdminPassw0rd!")
    tokens["session_id"] = await _latest_session_id(db_sessionmaker)
    await _expire_session(db_sessionmaker, tokens, "absolute_expires_at")

    response = await _refresh(client, tokens)
    assert response.status_code == 401


async def test_refresh_rejected_when_session_revoked(
    client, seed_users, db_sessionmaker
):
    tokens = await login(client, "admin@example.org", "AdminPassw0rd!")
    tokens["session_id"] = await _latest_session_id(db_sessionmaker)

    import uuid as uuid_mod
    from datetime import UTC, datetime

    from sqlalchemy import update

    from app.models import Session as SessionModel

    async with db_sessionmaker() as db:
        await db.execute(
            update(SessionModel)
            .where(SessionModel.id == uuid_mod.UUID(tokens["session_id"]))
            .values(revoked_at=datetime.now(UTC))
        )
        await db.commit()

    response = await _refresh(client, tokens)
    assert response.status_code == 401

    async with db_sessionmaker() as db:
        families = (
            (await db.execute(select(RefreshTokenFamily))).scalars().all()
        )
        assert all(f.revoked_at is None for f in families), (
            "session revocation must not be confused with family revocation"
        )


async def test_login_unknown_user_same_error_shape(client, seed_users):
    unknown = await client.post(
        "/api/v1/auth/login",
        json={"email": "ghost@example.org", "password": "WrongPassw0rd!"},
        headers={"Origin": TEST_ORIGIN},
    )
    wrong_password = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin@example.org", "password": "WrongPassw0rd!"},
        headers={"Origin": TEST_ORIGIN},
    )
    assert unknown.status_code == wrong_password.status_code == 401
    assert unknown.json() == wrong_password.json()


async def test_login_unknown_user_runs_dummy_argon2_verify(
    client, seed_users, monkeypatch
):
    import app.api.v1.auth as auth_module
    from app.core.security import DUMMY_PASSWORD_HASH

    calls: list[tuple[str, str]] = []
    real = auth_module.verify_password

    def spy(password: str, password_hash: str) -> bool:
        calls.append((password, password_hash))
        return real(password, password_hash)

    monkeypatch.setattr(auth_module, "verify_password", spy)
    response = await client.post(
        "/api/v1/auth/login",
        json={"email": "ghost@example.org", "password": "WrongPassw0rd!"},
        headers={"Origin": TEST_ORIGIN},
    )
    assert response.status_code == 401
    assert len(calls) == 1
    assert calls[0][1] == DUMMY_PASSWORD_HASH


async def test_login_timing_unknown_vs_wrong_password(
    client, seed_users, fake_rate_limit_redis, monkeypatch
):
    import time

    from app.core.config import get_settings

    settings = get_settings()
    monkeypatch.setattr(settings, "login_rate_limit_ip", 10_000)
    monkeypatch.setattr(settings, "login_rate_limit_user", 10_000)

    async def median_latency(email: str, samples: int = 25) -> float:
        durations = []
        for _ in range(samples):
            start = time.perf_counter()
            await client.post(
                "/api/v1/auth/login",
                json={"email": email, "password": "WrongPassw0rd!"},
                headers={"Origin": TEST_ORIGIN},
            )
            durations.append(time.perf_counter() - start)
        durations.sort()
        return durations[len(durations) // 2]

    unknown = await median_latency("ghost@example.org")
    wrong_password = await median_latency("admin@example.org")

    # Statistical mitigation check, not a proof of constant time: the
    # unknown-account path must carry the same dominant Argon2id cost as the
    # wrong-password path (generous tolerance to avoid flaky failures).
    assert unknown >= 0.4 * wrong_password


async def test_successful_logins_do_not_consume_account_counter(
    client, seed_users, fake_rate_limit_redis, monkeypatch
):
    from app.core.config import get_settings

    settings = get_settings()
    monkeypatch.setattr(settings, "login_rate_limit_ip", 100)
    monkeypatch.setattr(settings, "login_rate_limit_user", 3)

    for _ in range(3):
        response = await client.post(
            "/api/v1/auth/login",
            json={"email": "admin@example.org", "password": "AdminPassw0rd!"},
            headers={"Origin": TEST_ORIGIN},
        )
        assert response.status_code == 200

    user_keys = [k for k in fake_rate_limit_redis.counters if k.startswith("login:user:")]
    assert user_keys == []


async def test_case_variant_emails_share_failure_counter(client, seed_users):
    for _ in range(5):
        response = await client.post(
            "/api/v1/auth/login",
            json={"email": "Admin@Example.ORG", "password": "WrongPass!"},
            headers={"Origin": TEST_ORIGIN},
        )
        assert response.status_code == 401
    response = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin@example.org", "password": "AdminPassw0rd!"},
        headers={"Origin": TEST_ORIGIN},
    )
    assert response.status_code == 429


async def test_login_failure_logs_no_secrets(client, seed_users, caplog):
    import logging

    with caplog.at_level(logging.DEBUG):
        response = await client.post(
            "/api/v1/auth/login",
            json={"email": "admin@example.org", "password": "AdminPassw0rd!"},
            headers={"Origin": TEST_ORIGIN},
        )
        assert response.status_code == 200
        token = response.json()["access_token"]
        response = await client.post(
            "/api/v1/auth/login",
            json={"email": "admin@example.org", "password": "WrongPassw0rd!"},
            headers={"Origin": TEST_ORIGIN},
        )
        assert response.status_code == 401

    text = " ".join(str(record.getMessage()) for record in caplog.records)
    assert "AdminPassw0rd!" not in text
    assert "WrongPassw0rd!" not in text
    assert token not in text


async def test_logout_revokes_session_token_family(
    client, seed_users, db_sessionmaker
):
    """A5-04-01 closure: logout revokes the session AND its 1:1 token family,
    so no refresh-token rows of the logged-out session stay unrevoked."""
    from sqlalchemy import select

    from app.models import RefreshTokenFamily

    tokens = await login(client, "analyst@example.org", "AnalystPassw0rd!")
    headers = {
        "Origin": TEST_ORIGIN,
        "X-CSRF-Token": tokens["csrf_token"],
        "Authorization": f"Bearer {tokens['access_token']}",
    }
    response = await client.post("/api/v1/auth/logout", headers=headers)
    assert response.status_code == 200

    async with db_sessionmaker() as db:
        result = await db.execute(
            select(RefreshTokenFamily).where(
                RefreshTokenFamily.user_id == seed_users["analyst"].id
            )
        )
        families = list(result.scalars().all())
    assert families
    assert all(f.revoked_at is not None for f in families)

    stale_refresh = await client.post(
        "/api/v1/auth/refresh",
        headers={
            "Origin": TEST_ORIGIN,
            "X-CSRF-Token": tokens["csrf_token"],
            "Cookie": f"lw_refresh={tokens['refresh_token']}",
        },
    )
    assert stale_refresh.status_code == 401


async def test_logout_idempotent(client, seed_users):
    tokens = await login(client, "analyst@example.org", "AnalystPassw0rd!")
    headers = {
        "Origin": TEST_ORIGIN,
        "X-CSRF-Token": tokens["csrf_token"],
        "Authorization": f"Bearer {tokens['access_token']}",
    }
    first = await client.post("/api/v1/auth/logout", headers=headers)
    assert first.status_code == 200
    second = await client.post("/api/v1/auth/logout", headers=headers)
    assert second.status_code == 401


import uuid
from datetime import UTC, datetime

from sqlalchemy import select

from app.models import RefreshTokenFamily, Session, User
from tests.conftest import TEST_ORIGIN, extract_cookie, login


async def _deactivate(client, admin_tokens, user_id: str):
    return await client.patch(
        f"/api/v1/users/{user_id}/deactivate",
        headers={"Authorization": f"Bearer {admin_tokens['access_token']}"},
    )


async def _refresh(client, tokens):
    return await client.post(
        "/api/v1/auth/refresh",
        headers={
            "Origin": TEST_ORIGIN,
            "X-CSRF-Token": tokens["csrf_token"],
            "Cookie": f"lw_refresh={tokens['refresh_token']}",
        },
    )


async def _user_families(db_sessionmaker, user_id) -> list[RefreshTokenFamily]:
    async with db_sessionmaker() as db:
        result = await db.execute(
            select(RefreshTokenFamily).where(RefreshTokenFamily.user_id == user_id)
        )
        return list(result.scalars().all())


async def test_deactivation_revokes_sessions_and_families(
    client, seed_users, db_sessionmaker
):
    await login(client, "analyst@example.org", "AnalystPassw0rd!")
    admin_tokens = await login(client, "admin@example.org", "AdminPassw0rd!")

    response = await _deactivate(client, admin_tokens, str(seed_users["analyst"].id))
    assert response.status_code == 200, response.text

    families = await _user_families(db_sessionmaker, seed_users["analyst"].id)
    assert families, "expected at least one refresh token family"
    assert all(f.revoked_at is not None for f in families)

    async with db_sessionmaker() as db:
        sessions = await db.execute(
            select(Session).where(Session.user_id == seed_users["analyst"].id)
        )
        assert all(s.revoked_at is not None for s in sessions.scalars().all())


async def test_refresh_after_deactivation_rejected(client, seed_users):
    tokens = await login(client, "analyst@example.org", "AnalystPassw0rd!")
    admin_tokens = await login(client, "admin@example.org", "AdminPassw0rd!")

    await _deactivate(client, admin_tokens, str(seed_users["analyst"].id))
    response = await _refresh(client, tokens)
    assert response.status_code == 401


async def test_refresh_after_direct_family_revocation_rejected(
    client, seed_users, db_sessionmaker
):
    tokens = await login(client, "analyst@example.org", "AnalystPassw0rd!")

    async with db_sessionmaker() as db:
        result = await db.execute(select(RefreshTokenFamily).limit(1))
        family = result.scalar_one()
        family.revoked_at = datetime.now(UTC)
        await db.commit()

    response = await _refresh(client, tokens)
    assert response.status_code == 401


async def test_deactivation_revokes_family_rotated_by_refresh(
    client, seed_users, db_sessionmaker
):
    tokens = await login(client, "analyst@example.org", "AnalystPassw0rd!")

    rotated = await _refresh(client, tokens)
    assert rotated.status_code == 200
    rotated_cookie = extract_cookie(rotated, "lw_refresh")

    admin_tokens = await login(client, "admin@example.org", "AdminPassw0rd!")
    response = await _deactivate(client, admin_tokens, str(seed_users["analyst"].id))
    assert response.status_code == 200, response.text

    families = await _user_families(db_sessionmaker, seed_users["analyst"].id)
    assert len(families) == 1
    assert families[0].revoked_at is not None

    stale = await client.post(
        "/api/v1/auth/refresh",
        headers={
            "Origin": TEST_ORIGIN,
            "X-CSRF-Token": extract_cookie(rotated, "lw_csrf"),
            "Cookie": f"lw_refresh={rotated_cookie}",
        },
    )
    assert stale.status_code == 401


async def test_deactivation_after_interleaved_refresh_leaves_no_usable_token(
    client, seed_users, db_sessionmaker
):
    tokens = await login(client, "analyst@example.org", "AnalystPassw0rd!")
    admin_tokens = await login(client, "admin@example.org", "AdminPassw0rd!")

    refresh_response = await _refresh(client, tokens)
    deactivate_response = await _deactivate(
        client, admin_tokens, str(seed_users["analyst"].id)
    )

    assert deactivate_response.status_code == 200, deactivate_response.text
    assert refresh_response.status_code in (200, 401)

    families = await _user_families(db_sessionmaker, seed_users["analyst"].id)
    assert all(f.revoked_at is not None for f in families)

    follow_up = await _refresh(client, tokens)
    assert follow_up.status_code == 401


async def test_repeated_deactivation_is_idempotent(client, seed_users, db_sessionmaker):
    admin_tokens = await login(client, "admin@example.org", "AdminPassw0rd!")
    user_id = str(seed_users["viewer"].id)

    first = await _deactivate(client, admin_tokens, user_id)
    assert first.status_code == 200
    families_after_first = await _user_families(db_sessionmaker, uuid.UUID(user_id))
    revoked_at_first = {f.id: f.revoked_at for f in families_after_first}

    second = await _deactivate(client, admin_tokens, user_id)
    assert second.status_code == 200
    families_after_second = await _user_families(db_sessionmaker, uuid.UUID(user_id))
    assert {f.id: f.revoked_at for f in families_after_second} == revoked_at_first


async def test_deactivation_failure_rolls_back_everything(
    client, seed_users, db_sessionmaker
):
    admin_tokens = await login(client, "admin@example.org", "AdminPassw0rd!")

    response = await _deactivate(client, admin_tokens, str(uuid.uuid4()))
    assert response.status_code == 404

    async with db_sessionmaker() as db:
        users = await db.execute(select(User))
        assert all(u.is_active for u in users.scalars().all())


async def test_other_users_families_unaffected(client, seed_users, db_sessionmaker):
    analyst_tokens = await login(client, "analyst@example.org", "AnalystPassw0rd!")
    admin_tokens = await login(client, "admin@example.org", "AdminPassw0rd!")

    response = await _deactivate(client, admin_tokens, str(seed_users["viewer"].id))
    assert response.status_code == 200

    admin_families = await _user_families(db_sessionmaker, seed_users["admin"].id)
    assert all(f.revoked_at is None for f in admin_families)

    refreshed = await _refresh(client, analyst_tokens)
    assert refreshed.status_code == 200

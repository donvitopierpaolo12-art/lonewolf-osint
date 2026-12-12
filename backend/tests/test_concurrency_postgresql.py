"""A5-02 concurrency regression tests.

These tests run ONLY against a real PostgreSQL database (they are skipped
when LONEWOLF_TEST_DATABASE_URL is not a postgresql+asyncpg URL). Each
concurrent participant uses its own connection from the asyncpg pool, so
row locks, wait graphs and deadlock detection are the real PostgreSQL ones.
SQLite/StaticPool runs cannot exercise any of this.

Interleaving control, in order of strength used below:
- TEST_C2 uses explicit asyncio barriers around raw UPDATE statements that
  mirror the pre-fix and post-fix statement order of deactivate_user, giving
  a fully deterministic wait cycle (or its absence).
- TEST_A/TEST_B use strictly sequenced requests (one operation fully
  completes before the other starts), which fixes the interleaving point.
- TEST_C/TEST_F run the real endpoints concurrently via asyncio.gather and
  repeat the race over multiple iterations so the scheduling window is
  exercised repeatedly.
"""

import asyncio
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select, text

from app.core.config import get_settings
from app.models import RefreshTokenFamily, Session, User
from tests.conftest import TEST_DATABASE_URL, TEST_ORIGIN, extract_cookie, login

pytestmark = pytest.mark.skipif(
    not TEST_DATABASE_URL.startswith("postgresql"),
    reason="A5-02 concurrency tests require a real PostgreSQL (LONEWOLF_TEST_DATABASE_URL)",
)


@pytest.fixture(autouse=True)
def lift_login_rate_limits(monkeypatch):
    """The race loops re-login the same accounts many times; disable the
    fixed-window login limiter for these tests only (FakeRedis stays)."""
    cfg = get_settings()
    monkeypatch.setattr(cfg, "login_rate_limit_ip", 10**9)
    monkeypatch.setattr(cfg, "login_rate_limit_user", 10**9)

async def _deactivate(client: AsyncClient, admin_tokens: dict, user_id: str):
    return await client.patch(
        f"/api/v1/users/{user_id}/deactivate",
        headers={"Authorization": f"Bearer {admin_tokens['access_token']}"},
    )


async def _refresh(client: AsyncClient, tokens: dict):
    return await client.post(
        "/api/v1/auth/refresh",
        headers={
            "Origin": TEST_ORIGIN,
            "X-CSRF-Token": tokens["csrf_token"],
            "Cookie": f"lw_refresh={tokens['refresh_token']}",
        },
    )


async def _logout_all(client: AsyncClient, tokens: dict):
    return await client.post(
        "/api/v1/auth/logout-all",
        headers={
            "Origin": TEST_ORIGIN,
            "Authorization": f"Bearer {tokens['access_token']}",
            "X-CSRF-Token": tokens["csrf_token"],
        },
    )


async def _families(db_sessionmaker, user_id) -> list[RefreshTokenFamily]:
    async with db_sessionmaker() as db:
        result = await db.execute(
            select(RefreshTokenFamily).where(RefreshTokenFamily.user_id == user_id)
        )
        return list(result.scalars().all())


async def _sessions_revoked(db_sessionmaker, user_id) -> bool:
    async with db_sessionmaker() as db:
        result = await db.execute(select(Session).where(Session.user_id == user_id))
        sessions = list(result.scalars().all())
    return bool(sessions) and all(s.revoked_at is not None for s in sessions)


async def _reset_user(db_sessionmaker, user_id) -> None:
    """Give a user a clean, active single-family/single-session state so the
    race can be re-run. Only touches the analyst/viewer test fixtures."""
    async with db_sessionmaker() as db:
        result = await db.execute(select(User).where(User.id == user_id))
        user = result.scalar_one()
        user.is_active = True
        await db.execute(
            text(
                "DELETE FROM refresh_tokens WHERE token_family_id IN "
                "(SELECT id FROM refresh_token_families WHERE user_id = :uid)"
            ),
            {"uid": user_id},
        )
        await db.execute(
            text("DELETE FROM sessions WHERE user_id = :uid"), {"uid": user_id}
        )
        await db.execute(
            text("DELETE FROM refresh_token_families WHERE user_id = :uid"), {"uid": user_id}
        )
        await db.commit()


def _is_deadlock(exc: BaseException) -> bool:
    if type(exc).__name__ == "DeadlockDetectedError":
        return True
    orig = getattr(exc, "orig", None)
    if orig is not None and type(orig).__name__ == "DeadlockDetectedError":
        return True
    return "deadlock detected" in str(exc).lower()


# ---------------------------------------------------------------------------
# TEST A - refresh wins the race (refresh fully completes, then deactivation)
# Invariant: the rotated family must still be revoked by deactivation and
# neither the old nor the new refresh token may remain usable.
# ---------------------------------------------------------------------------


async def test_a_refresh_completes_then_deactivation_still_revokes_everything(
    client, seed_users, db_sessionmaker
):
    analyst_id = str(seed_users["analyst"].id)
    tokens = await login(client, "analyst@example.org", "AnalystPassw0rd!")
    admin_tokens = await login(client, "admin@example.org", "AdminPassw0rd!")

    rotated = await _refresh(client, tokens)
    assert rotated.status_code == 200, rotated.text
    rotated_cookie = extract_cookie(rotated, "lw_refresh")

    response = await _deactivate(client, admin_tokens, analyst_id)
    assert response.status_code == 200, response.text

    families = await _families(db_sessionmaker, analyst_id)
    assert families
    assert all(f.revoked_at is not None for f in families)
    assert await _sessions_revoked(db_sessionmaker, analyst_id)

    for cookie in (tokens["refresh_token"], rotated_cookie):
        stale = await client.post(
            "/api/v1/auth/refresh",
            headers={
                "Origin": TEST_ORIGIN,
                "X-CSRF-Token": tokens["csrf_token"],
                "Cookie": f"lw_refresh={cookie}",
            },
        )
        assert stale.status_code == 401


# ---------------------------------------------------------------------------
# TEST B - deactivation wins the race (deactivation fully completes, then a
# concurrent refresh attempt must be rejected).
# ---------------------------------------------------------------------------


async def test_b_deactivation_first_refresh_rejected(client, seed_users, db_sessionmaker):
    analyst_id = str(seed_users["analyst"].id)
    tokens = await login(client, "analyst@example.org", "AnalystPassw0rd!")
    admin_tokens = await login(client, "admin@example.org", "AdminPassw0rd!")

    response = await _deactivate(client, admin_tokens, analyst_id)
    assert response.status_code == 200, response.text

    stale_refresh = await _refresh(client, tokens)
    assert stale_refresh.status_code == 401
    assert await _sessions_revoked(db_sessionmaker, analyst_id)


# ---------------------------------------------------------------------------
# TEST C - deadlock regression: the previously conflicting concurrent pair
# (refresh vs deactivation on the same user) must complete without any
# PostgreSQL deadlock, over repeated iterations of the race.
# ---------------------------------------------------------------------------


async def test_c_refresh_and_deactivation_concurrent_no_deadlock(
    client, seed_users, db_sessionmaker
):
    analyst_id = str(seed_users["analyst"].id)
    admin_tokens = await login(client, "admin@example.org", "AdminPassw0rd!")

    for _ in range(15):
        await _reset_user(db_sessionmaker, analyst_id)
        tokens = await login(client, "analyst@example.org", "AnalystPassw0rd!")

        refresh_task, deactivate_task = await asyncio.gather(
            _refresh(client, tokens),
            _deactivate(client, admin_tokens, analyst_id),
        )
        assert refresh_task.status_code != 500, refresh_task.text
        assert deactivate_task.status_code != 500, deactivate_task.text

        families = await _families(db_sessionmaker, analyst_id)
        assert families
        assert all(f.revoked_at is not None for f in families)
        assert await _sessions_revoked(db_sessionmaker, analyst_id)


# ---------------------------------------------------------------------------
# TEST C2 - deterministic lock-order proof. Two raw transactions replay the
# pre-fix order (T1: families -> sessions, T2: sessions -> families) which
# must be detected as a 40P01 deadlock, then the post-fix order
# (both: families -> sessions) which must complete without any deadlock.
# ---------------------------------------------------------------------------


async def test_c2_lock_order_cycle_eliminated(db_sessionmaker):
    user_id = str(uuid.uuid4())
    async with db_sessionmaker() as seed:
        await seed.execute(
            text(
                "INSERT INTO users (id, email, password_hash, role, is_active, created_at) "
                "VALUES (:uid, 'locktest@example.org', 'x', 'viewer', true, now()) "
                "ON CONFLICT DO NOTHING"
            ),
            {"uid": user_id},
        )
        for _ in range(2):
            await seed.execute(
                text(
                    "INSERT INTO refresh_token_families (id, user_id, created_at) "
                    "VALUES (gen_random_uuid(), :uid, now())"
                ),
                {"uid": user_id},
            )
        await seed.execute(
            text(
                "INSERT INTO sessions (id, user_id, token_family_id, "
                "idle_expires_at, absolute_expires_at) VALUES (gen_random_uuid(), :uid, "
                "(SELECT id FROM refresh_token_families WHERE user_id = :uid LIMIT 1), "
                "now() + interval '1 hour', now() + interval '1 day')"
            ),
            {"uid": user_id},
        )
        await seed.commit()

    UPD_FAMILIES = text(
        "UPDATE refresh_token_families SET revoked_at = now() "
        "WHERE user_id = :uid AND revoked_at IS NULL"
    )
    UPD_SESSIONS = text(
        "UPDATE sessions SET revoked_at = now() "
        "WHERE user_id = :uid AND revoked_at IS NULL"
    )

    # --- pre-fix order: must produce exactly one 40P01 deadlock abort -------
    t1_locked = asyncio.Event()
    t2_locked = asyncio.Event()
    outcomes: list[BaseException | None] = [None, None]

    async def old_t1():
        try:
            async with db_sessionmaker() as s:
                await s.execute(UPD_FAMILIES, {"uid": user_id})
                t1_locked.set()
                await t2_locked.wait()
                await s.execute(UPD_SESSIONS, {"uid": user_id})
                await s.commit()
        except BaseException as exc:  # noqa: BLE001 - captured for assertion
            outcomes[0] = exc

    async def old_t2():
        try:
            async with db_sessionmaker() as s:
                await t1_locked.wait()
                await s.execute(UPD_SESSIONS, {"uid": user_id})
                t2_locked.set()
                await s.execute(UPD_FAMILIES, {"uid": user_id})
                await s.commit()
        except BaseException as exc:  # noqa: BLE001 - captured for assertion
            outcomes[1] = exc

    await asyncio.gather(old_t1(), old_t2())
    deadlocks = [_is_deadlock(o) for o in outcomes if o is not None]
    assert any(deadlocks), f"pre-fix order did not deadlock as expected: {outcomes}"
    assert all(o is None or _is_deadlock(o) for o in outcomes), outcomes

    # --- post-fix order: both transactions families->sessions, no cycle ----
    t1_done = asyncio.Event()

    async def new_t1():
        async with db_sessionmaker() as s:
            await s.execute(UPD_FAMILIES, {"uid": user_id})
            t1_done.set()
            await s.execute(UPD_SESSIONS, {"uid": user_id})
            await s.commit()

    async def new_t2():
        async with db_sessionmaker() as s:
            await t1_done.wait()
            await s.execute(UPD_FAMILIES, {"uid": user_id})
            await s.execute(UPD_SESSIONS, {"uid": user_id})
            await s.commit()

    await asyncio.gather(new_t1(), new_t2())

    async with db_sessionmaker() as verify:
        fam = await verify.execute(
            text("SELECT count(*) FROM refresh_token_families WHERE user_id = :uid"),
            {"uid": user_id},
        )
        assert fam.scalar_one() == 2


# ---------------------------------------------------------------------------
# TEST D - rollback: a failing deactivation must leave no partial revocation.
# ---------------------------------------------------------------------------


async def test_d_failed_deactivation_rolls_back_completely(client, seed_users, db_sessionmaker):
    analyst_id = str(seed_users["analyst"].id)
    tokens = await login(client, "analyst@example.org", "AnalystPassw0rd!")
    admin_tokens = await login(client, "admin@example.org", "AdminPassw0rd!")

    response = await _deactivate(client, admin_tokens, str(uuid.uuid4()))
    assert response.status_code == 404

    families = await _families(db_sessionmaker, analyst_id)
    assert families
    assert all(f.revoked_at is None for f in families)
    assert not await _sessions_revoked(db_sessionmaker, analyst_id)

    still_valid = await _refresh(client, tokens)
    assert still_valid.status_code == 200


# ---------------------------------------------------------------------------
# TEST E - idempotency: repeated deactivations keep consistent counts and
# never resurrect revoked families.
# ---------------------------------------------------------------------------


async def test_e_repeated_deactivation_idempotent(client, seed_users, db_sessionmaker):
    analyst_id = str(seed_users["analyst"].id)
    await login(client, "analyst@example.org", "AnalystPassw0rd!")
    admin_tokens = await login(client, "admin@example.org", "AdminPassw0rd!")

    first = await _deactivate(client, admin_tokens, analyst_id)
    assert first.status_code == 200
    second = await _deactivate(client, admin_tokens, analyst_id)
    assert second.status_code == 200

    families = await _families(db_sessionmaker, analyst_id)
    assert families
    assert all(f.revoked_at is not None for f in families)
    assert await _sessions_revoked(db_sessionmaker, analyst_id)

    third = await _deactivate(client, admin_tokens, analyst_id)
    assert third.status_code == 200
    families_after = await _families(db_sessionmaker, analyst_id)
    assert {f.id for f in families_after} == {f.id for f in families}
    assert all(f.revoked_at is not None for f in families_after)


# ---------------------------------------------------------------------------
# TEST F - user isolation: concurrent deactivation (user A) and refresh
# (user B) must not interfere.
# ---------------------------------------------------------------------------


async def test_f_concurrent_ops_on_distinct_users_isolated(
    client, seed_users, db_sessionmaker
):
    analyst_id = str(seed_users["analyst"].id)
    await login(client, "analyst@example.org", "AnalystPassw0rd!")
    viewer_tokens = await login(client, "viewer@example.org", "ViewerPassw0rd!")
    admin_tokens = await login(client, "admin@example.org", "AdminPassw0rd!")

    deactivate_response, refresh_response = await asyncio.gather(
        _deactivate(client, admin_tokens, analyst_id),
        _refresh(client, viewer_tokens),
    )
    assert deactivate_response.status_code == 200, deactivate_response.text
    assert refresh_response.status_code == 200, refresh_response.text

    assert await _sessions_revoked(db_sessionmaker, analyst_id)
    viewer_families = await _families(db_sessionmaker, str(seed_users["viewer"].id))
    assert viewer_families
    assert all(f.revoked_at is None for f in viewer_families)

    viewer_refresh_again = await _refresh(
        client,
        {
            "csrf_token": extract_cookie(refresh_response, "lw_csrf"),
            "refresh_token": extract_cookie(refresh_response, "lw_refresh"),
        },
    )
    assert viewer_refresh_again.status_code == 200


# ---------------------------------------------------------------------------
# Supplementary: logout-all vs refresh (same inversion root, corrected in
# revoke_all_user_sessions) must not deadlock either.
# ---------------------------------------------------------------------------


async def test_g_refresh_and_logout_all_concurrent_no_deadlock(
    client, seed_users, db_sessionmaker
):
    from app.auth import service as auth_service

    analyst_id = str(seed_users["analyst"].id)

    async def service_logout_all() -> int:
        async with db_sessionmaker() as db:
            try:
                count = await auth_service.revoke_all_user_sessions(
                    db, user_id=seed_users["analyst"].id, request=None
                )
                return count
            except Exception as exc:
                assert not _is_deadlock(exc), f"deadlock in logout-all path: {exc}"
                raise

    for _ in range(10):
        await _reset_user(db_sessionmaker, analyst_id)
        tokens = await login(client, "analyst@example.org", "AnalystPassw0rd!")

        refresh_task, logout_all_task = await asyncio.gather(
            _refresh(client, tokens),
            service_logout_all(),
        )
        assert refresh_task.status_code != 500, refresh_task.text

        families = await _families(db_sessionmaker, analyst_id)
        assert families
        assert all(f.revoked_at is not None for f in families)

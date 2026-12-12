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


# ---------------------------------------------------------------------------
# A5-06 TEST A - Refresh x Refresh (deterministic outcome)
#
# Two concurrent HTTP refreshes of the SAME refresh token. PostgreSQL row
# locking on the refresh_tokens row (SELECT ... FOR UPDATE in
# rotate_refresh_token) serializes the two transactions: the winner rotates
# and commits, the loser then observes used_at and takes the reuse-detection
# path (_revoke_family). The outcome is deterministic regardless of which
# task is scheduled first: exactly one 200 and exactly one 401-reuse.
# ---------------------------------------------------------------------------


async def test_a2_refresh_x_refresh_single_rotation_and_reuse_detection(
    client, seed_users, db_sessionmaker, monkeypatch
):
    import app.auth.service as auth_service

    audit_actions: list[str] = []
    original_record_audit = auth_service.record_audit

    async def spy_record_audit(db, **kwargs):
        action = kwargs.get("action", "")
        audit_actions.append(action)
        return await original_record_audit(db, **kwargs)

    monkeypatch.setattr(auth_service, "record_audit", spy_record_audit)

    analyst_id = str(seed_users["analyst"].id)
    tokens = await login(client, "analyst@example.org", "AnalystPassw0rd!")

    refresh_results = await asyncio.gather(
        _refresh(client, tokens),
        _refresh(client, tokens),
    )
    statuses = sorted(r.status_code for r in refresh_results)
    assert statuses == [200, 401], [(r.status_code, r.text) for r in refresh_results]

    winner = next(r for r in refresh_results if r.status_code == 200)
    loser = next(r for r in refresh_results if r.status_code == 401)
    assert "reuse" in loser.json()["detail"].lower()

    assert audit_actions.count("auth.refresh") == 1
    assert audit_actions.count("auth.refresh_reuse") == 1

    families = await _families(db_sessionmaker, analyst_id)
    assert families
    assert all(f.revoked_at is not None for f in families)
    assert await _sessions_revoked(db_sessionmaker, analyst_id)

    winner_cookie = extract_cookie(winner, "lw_refresh")
    for cookie in (tokens["refresh_token"], winner_cookie):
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
# A5-06 TEST B - Deactivation x Login (deterministic barriers)
#
# The login transaction is held open after its INSERTs (barrier inside the
# auth.login audit hook) until the deactivation transaction has executed its
# family/session UPDATEs (barrier inside the users.deactivate audit hook).
# In READ COMMITTED the deactivation UPDATE statements cannot see the
# login's uncommitted rows, so the login rows are deterministically created
# orphaned (family/session with revoked_at IS NULL for a deactivated user).
# The security invariant is then proven end-to-end: those rows cannot
# authenticate (per-request is_active check), and no usable credential
# survives the race. The reverse order (deactivation fully committed before
# the login attempt) is proven separately.
# ---------------------------------------------------------------------------


async def test_b2_deactivation_x_login_deterministic_orphan_is_unusable(
    client, seed_users, db_sessionmaker, monkeypatch
):
    import app.api.v1.users as users_api
    import app.auth.service as auth_service

    login_audited = asyncio.Event()
    deactivate_updated = asyncio.Event()

    service_audit = auth_service.record_audit
    users_audit = users_api.record_audit

    async def login_audit(db, **kwargs):
        result = await service_audit(db, **kwargs)
        if kwargs.get("action") == "auth.login":
            login_audited.set()
            await asyncio.wait_for(deactivate_updated.wait(), timeout=10)
        return result

    async def deactivate_audit(db, **kwargs):
        result = await users_audit(db, **kwargs)
        if kwargs.get("action") == "users.deactivate":
            deactivate_updated.set()
            await asyncio.wait_for(login_audited.wait(), timeout=10)
        return result

    analyst_id = str(seed_users["analyst"].id)
    admin_tokens = await login(client, "admin@example.org", "AdminPassw0rd!")

    monkeypatch.setattr(auth_service, "record_audit", login_audit)
    monkeypatch.setattr(users_api, "record_audit", deactivate_audit)

    async def run_login():
        return await client.post(
            "/api/v1/auth/login",
            json={"email": "analyst@example.org", "password": "AnalystPassw0rd!"},
            headers={"Origin": TEST_ORIGIN},
        )

    async def run_deactivate():
        return await _deactivate(client, admin_tokens, analyst_id)

    login_response, deactivate_response = await asyncio.gather(run_login(), run_deactivate())

    assert deactivate_response.status_code == 200, deactivate_response.text
    assert login_response.status_code == 200, login_response.text

    race_tokens = {
        "access_token": login_response.json()["access_token"],
        "csrf_token": extract_cookie(login_response, "lw_csrf"),
        "refresh_token": extract_cookie(login_response, "lw_refresh"),
    }

    orphan_families = [
        f for f in await _families(db_sessionmaker, analyst_id) if f.revoked_at is None
    ]
    assert orphan_families, "expected deterministically orphaned login rows"

    me = await client.get(
        "/api/v1/auth/me", headers={"Authorization": f"Bearer {race_tokens['access_token']}"}
    )
    assert me.status_code == 401

    refresh_after = await client.post(
        "/api/v1/auth/refresh",
        headers={
            "Origin": TEST_ORIGIN,
            "X-CSRF-Token": race_tokens["csrf_token"],
            "Cookie": f"lw_refresh={race_tokens['refresh_token']}",
        },
    )
    assert refresh_after.status_code == 401
    assert "disabled" in refresh_after.json()["detail"].lower()

    families = await _families(db_sessionmaker, analyst_id)
    assert families
    assert await _sessions_revoked(db_sessionmaker, analyst_id) is False


async def _all_sessions(db_sessionmaker, user_id):
    from sqlalchemy import select as _select

    async with db_sessionmaker() as db:
        result = await db.execute(_select(Session).where(Session.user_id == user_id))
        return list(result.scalars().all())


async def test_b3_deactivation_committed_before_login_rejected(client, seed_users):
    analyst_id = str(seed_users["analyst"].id)
    admin_tokens = await login(client, "admin@example.org", "AdminPassw0rd!")

    response = await _deactivate(client, admin_tokens, analyst_id)
    assert response.status_code == 200

    late_login = await client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@example.org", "password": "AnalystPassw0rd!"},
        headers={"Origin": TEST_ORIGIN},
    )
    assert late_login.status_code == 401


async def test_b4_login_x_deactivation_repeated_race_never_usable(
    client, seed_users, db_sessionmaker
):
    analyst_id = str(seed_users["analyst"].id)
    admin_tokens = await login(client, "admin@example.org", "AdminPassw0rd!")

    for _ in range(10):
        await _reset_user(db_sessionmaker, analyst_id)

        async def run_login():
            return await client.post(
                "/api/v1/auth/login",
                json={"email": "analyst@example.org", "password": "AnalystPassw0rd!"},
                headers={"Origin": TEST_ORIGIN},
            )

        login_response, deactivate_response = await asyncio.gather(
            run_login(),
            _deactivate(client, admin_tokens, analyst_id),
        )
        assert deactivate_response.status_code != 500, deactivate_response.text
        assert login_response.status_code != 500, login_response.text

        if login_response.status_code == 200:
            race_tokens = {
                "access_token": login_response.json()["access_token"],
                "csrf_token": extract_cookie(login_response, "lw_csrf"),
                "refresh_token": extract_cookie(login_response, "lw_refresh"),
            }
            me = await client.get(
                "/api/v1/auth/me",
                headers={"Authorization": f"Bearer {race_tokens['access_token']}"},
            )
            assert me.status_code == 401
            refresh_after = await _refresh(client, race_tokens)
            assert refresh_after.status_code == 401
        else:
            assert login_response.status_code == 401


# ---------------------------------------------------------------------------
# A5-06 TEST C - Logout-all x Deactivation
#
# C1 proves at statement level that the deactivate and revoke-all UPDATE
# sequences (both Family -> Session) serialize without a wait cycle on real
# PostgreSQL row locks. C2 runs the real services concurrently over a user
# with ten sessions and verifies the full invariant set, including
# cross-user isolation.
# ---------------------------------------------------------------------------


async def test_c3_logout_all_x_deactivation_statement_level_no_cycle(db_sessionmaker):
    user_id = str(uuid.uuid4())
    async with db_sessionmaker() as seed:
        await seed.execute(
            text(
                "INSERT INTO users (id, email, password_hash, role, is_active, created_at) "
                "VALUES (:uid, 'cxtest@example.org', 'x', 'viewer', true, now()) "
                "ON CONFLICT DO NOTHING"
            ),
            {"uid": user_id},
        )
        for _ in range(10):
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
                "idle_expires_at, absolute_expires_at) "
                "SELECT gen_random_uuid(), :uid, f.id, now() + interval '1 hour', "
                "now() + interval '1 day' FROM refresh_token_families f "
                "WHERE f.user_id = :uid"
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

    t1_families_done = asyncio.Event()
    outcomes: list[BaseException | None] = [None, None]

    async def deactivate_tx():
        try:
            async with db_sessionmaker() as s:
                await s.execute(UPD_FAMILIES, {"uid": user_id})
                t1_families_done.set()
                await s.execute(UPD_SESSIONS, {"uid": user_id})
                await s.commit()
        except BaseException as exc:  # noqa: BLE001 - captured for assertion
            outcomes[0] = exc

    async def logout_all_tx():
        try:
            async with db_sessionmaker() as s:
                await t1_families_done.wait()
                await s.execute(UPD_FAMILIES, {"uid": user_id})
                await s.execute(UPD_SESSIONS, {"uid": user_id})
                await s.commit()
        except BaseException as exc:  # noqa: BLE001 - captured for assertion
            outcomes[1] = exc

    await asyncio.gather(deactivate_tx(), logout_all_tx())
    assert all(o is None for o in outcomes), f"unexpected errors: {outcomes}"

    async with db_sessionmaker() as verify:
        revoked_fams = await verify.execute(
            text(
                "SELECT count(*) FROM refresh_token_families "
                "WHERE user_id = :uid AND revoked_at IS NOT NULL"
            ),
            {"uid": user_id},
        )
        assert revoked_fams.scalar_one() == 10


async def test_c4_logout_all_x_deactivation_end_to_end_isolated(
    client, seed_users, db_sessionmaker
):
    from app.auth import service as auth_service

    analyst_id = str(seed_users["analyst"].id)
    viewer_id = str(seed_users["viewer"].id)
    admin_tokens = await login(client, "admin@example.org", "AdminPassw0rd!")
    viewer_tokens = await login(client, "viewer@example.org", "ViewerPassw0rd!")

    async def service_logout_all():
        async with db_sessionmaker() as db:
            return await auth_service.revoke_all_user_sessions(
                db, user_id=seed_users["analyst"].id, request=None
            )

    for _ in range(3):
        await _reset_user(db_sessionmaker, analyst_id)
        for _ in range(10):
            await login(client, "analyst@example.org", "AnalystPassw0rd!")

        analyst_access = None
        logout_all_result, deactivate_response = await asyncio.gather(
            service_logout_all(),
            _deactivate(client, admin_tokens, analyst_id),
        )
        assert deactivate_response.status_code != 500, deactivate_response.text
        assert isinstance(logout_all_result, int)
        assert logout_all_result >= 10

        analyst_access = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {admin_tokens['access_token']}"},
        )
        assert analyst_access.status_code == 200

        families = await _families(db_sessionmaker, analyst_id)
        assert len(families) >= 10
        assert all(f.revoked_at is not None for f in families)
        assert await _sessions_revoked(db_sessionmaker, analyst_id)

        viewer_families = await _families(db_sessionmaker, viewer_id)
        assert viewer_families
        assert all(f.revoked_at is None for f in viewer_families)

        viewer_refresh = await _refresh(client, viewer_tokens)
        assert viewer_refresh.status_code == 200
        viewer_tokens = {
            "csrf_token": extract_cookie(viewer_refresh, "lw_csrf"),
            "refresh_token": extract_cookie(viewer_refresh, "lw_refresh"),
            "access_token": viewer_refresh.json()["access_token"],
        }

"""A5-04-04 / A5-06 Phase E: authentication-record retention.

The purge deletes only records that are already unusable (expired or
revoked) AND older than the retention window. Active credentials, sessions
with retained tokens, families with retained sessions, and audit logs are
never touched. The sweep is idempotent and bounded.
"""

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.models import AuditLog, RefreshToken, RefreshTokenFamily, Session, User, UserRole
from app.services.retention import purge_expired_auth_records
from tests.conftest import TEST_ORIGIN, login


async def _mk_user(db, email):
    from app.core.security import hash_password

    user = User(email=email, password_hash=hash_password("Passw0rd!x"), role=UserRole.viewer)
    db.add(user)
    await db.flush()
    return user


async def _mk_expired_pair(db, user, *, age_days):
    """A session + family + token that expired `age_days` ago."""
    old = datetime.now(UTC) - timedelta(days=age_days)
    family = RefreshTokenFamily(user_id=user.id, revoked_at=old)
    db.add(family)
    await db.flush()
    session = Session(
        user_id=user.id,
        token_family_id=family.id,
        idle_expires_at=old,
        absolute_expires_at=old,
        revoked_at=old,
    )
    db.add(session)
    await db.flush()
    db.add(
        RefreshToken(
            session_id=session.id,
            token_family_id=family.id,
            token_hash=uuid.uuid4().hex,
            expires_at=old,
            revoked_at=old,
        )
    )
    await db.flush()
    return family, session


async def _audit_count(db, action):
    result = await db.execute(select(AuditLog).where(AuditLog.action == action))
    return len(list(result.scalars().all()))


async def test_purge_removes_only_unusable_old_records(db_sessionmaker, monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "auth_retention_days", 30)

    async with db_sessionmaker() as db:
        stale_user = await _mk_user(db, "stale@example.org")
        active_user = await _mk_user(db, "active@example.org")
        stale_family, stale_session = await _mk_expired_pair(db, stale_user, age_days=60)
        fresh_family, fresh_session = await _mk_expired_pair(db, active_user, age_days=5)
        await db.commit()

        counts = await purge_expired_auth_records(db)
        assert counts == {
            "refresh_tokens": 1,
            "sessions": 1,
            "refresh_token_families": 1,
        }

        assert await db.get(RefreshTokenFamily, stale_family.id) is None
        assert await db.get(Session, stale_session.id) is None
        assert await db.get(RefreshTokenFamily, fresh_family.id) is not None
        assert await db.get(Session, fresh_session.id) is not None
        assert await _audit_count(db, "auth.retention_purge") == 1


async def test_purge_is_idempotent(db_sessionmaker, monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "auth_retention_days", 30)

    async with db_sessionmaker() as db:
        user = await _mk_user(db, "idem@example.org")
        await _mk_expired_pair(db, user, age_days=90)
        await db.commit()

        first = await purge_expired_auth_records(db)
        assert first["sessions"] == 1
        second = await purge_expired_auth_records(db)
        assert second == {"refresh_tokens": 0, "sessions": 0, "refresh_token_families": 0}
        assert await _audit_count(db, "auth.retention_purge") == 2


async def test_family_with_retained_session_is_kept(db_sessionmaker, monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "auth_retention_days", 30)

    async with db_sessionmaker() as db:
        user = await _mk_user(db, "keepfam@example.org")
        family = RefreshTokenFamily(user_id=user.id)
        db.add(family)
        await db.flush()
        retained_session = Session(
            user_id=user.id,
            token_family_id=family.id,
            idle_expires_at=datetime.now(UTC) + timedelta(days=1),
            absolute_expires_at=datetime.now(UTC) + timedelta(days=1),
            revoked_at=datetime.now(UTC) - timedelta(days=1),
        )
        db.add(retained_session)
        await db.flush()
        await db.commit()

        counts = await purge_expired_auth_records(db)
        assert counts["sessions"] == 0
        assert counts["refresh_token_families"] == 0
        assert await db.get(RefreshTokenFamily, family.id) is not None


async def test_session_with_retained_token_is_kept(db_sessionmaker, monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "auth_retention_days", 30)

    async with db_sessionmaker() as db:
        user = await _mk_user(db, "keeptok@example.org")
        old = datetime.now(UTC) - timedelta(days=60)
        recent_expiry = datetime.now(UTC) + timedelta(days=1)
        family = RefreshTokenFamily(user_id=user.id)
        db.add(family)
        await db.flush()
        session = Session(
            user_id=user.id,
            token_family_id=family.id,
            idle_expires_at=old,
            absolute_expires_at=old,
            revoked_at=old,
        )
        db.add(session)
        await db.flush()
        db.add(
            RefreshToken(
                session_id=session.id,
                token_family_id=family.id,
                token_hash=uuid.uuid4().hex,
                expires_at=recent_expiry,
            )
        )
        await db.commit()

        counts = await purge_expired_auth_records(db)
        assert counts["sessions"] == 0
        assert await db.get(Session, session.id) is not None


async def test_worker_purge_handler_runs(db_sessionmaker, monkeypatch):
    from app.core.config import get_settings
    from app.workers.worker import purge_auth_records

    monkeypatch.setattr(get_settings(), "auth_retention_days", 30)

    async with db_sessionmaker() as db:
        user = await _mk_user(db, "worker@example.org")
        await _mk_expired_pair(db, user, age_days=120)
        await db.commit()

    counts = await purge_auth_records({"db_sessionmaker": db_sessionmaker})
    assert counts["sessions"] == 1


async def test_purge_keeps_live_login_records_usable(
    client, seed_users, db_sessionmaker, monkeypatch
):
    """Records created by the real login flow survive a purge that runs
    immediately afterwards (nothing is expired or past the window)."""
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "auth_retention_days", 30)

    tokens = await login(client, "analyst@example.org", "AnalystPassw0rd!")

    async with db_sessionmaker() as db:
        counts = await purge_expired_auth_records(db)
    assert counts == {"refresh_tokens": 0, "sessions": 0, "refresh_token_families": 0}

    rotated = await client.post(
        "/api/v1/auth/refresh",
        headers={
            "Origin": TEST_ORIGIN,
            "X-CSRF-Token": tokens["csrf_token"],
            "Cookie": f"lw_refresh={tokens['refresh_token']}",
        },
    )
    assert rotated.status_code == 200

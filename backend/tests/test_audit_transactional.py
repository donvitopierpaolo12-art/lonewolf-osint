"""A2 transactional audit tests.

record_audit must never commit on its own: the audited operation and its
audit entry belong to the same transaction, owned by the caller. A failure
while recording the audit must abort the whole operation (fail-closed).
"""

import uuid

import pytest
from sqlalchemy import select

from app.models import AuditLog, Investigation, RefreshTokenFamily, Session, User
from app.services.audit import record_audit

from .conftest import TEST_ORIGIN, login


async def _audit_count(sessionmaker, action: str) -> int:
    async with sessionmaker() as session:
        result = await session.execute(select(AuditLog).where(AuditLog.action == action))
        return len(result.scalars().all())


async def test_record_audit_does_not_commit(db_sessionmaker):
    async with db_sessionmaker() as session:
        await record_audit(session, action="audit.no_commit_test")

        async with db_sessionmaker() as observer:
            result = await observer.execute(
                select(AuditLog).where(AuditLog.action == "audit.no_commit_test")
            )
            assert result.scalars().all() == [], "record_audit committed on its own"


async def test_caller_commit_persists_operation_and_audit(db_sessionmaker):
    async with db_sessionmaker() as session:
        user = User(email="commit-audit@example.org", password_hash="x")
        session.add(user)
        await session.flush()
        await record_audit(
            session,
            user_id=user.id,
            action="audit.caller_commit",
            resource_type="user",
            resource_id=str(user.id),
        )
        await session.commit()

    async with db_sessionmaker() as observer:
        audit = (
            await observer.execute(select(AuditLog).where(AuditLog.action == "audit.caller_commit"))
        ).scalar_one()
        assert audit.resource_id == str(user.id)
        stored = (
            await observer.execute(select(User).where(User.email == "commit-audit@example.org"))
        ).scalar_one()
        assert stored.id == user.id


async def test_rollback_discards_operation_and_audit(db_sessionmaker):
    async with db_sessionmaker() as session:
        user = User(email="rollback-audit@example.org", password_hash="x")
        session.add(user)
        await session.flush()
        await record_audit(
            session,
            user_id=user.id,
            action="audit.rollback_test",
            resource_type="user",
            resource_id=str(user.id),
        )
        await session.rollback()

    async with db_sessionmaker() as observer:
        users = (
            (await observer.execute(select(User).where(User.email == "rollback-audit@example.org")))
            .scalars()
            .all()
        )
        audits = (
            (
                await observer.execute(
                    select(AuditLog).where(AuditLog.action == "audit.rollback_test")
                )
            )
            .scalars()
            .all()
        )
        assert users == [] and audits == []


async def test_audit_failure_aborts_user_creation(client, seed_users, db_sessionmaker, monkeypatch):
    async def _broken_audit(*args, **kwargs):
        raise RuntimeError("audit backend down")

    monkeypatch.setattr("app.api.v1.users.record_audit", _broken_audit)

    tokens = await login(client, "admin@example.org", "AdminPassw0rd!")
    with pytest.raises(RuntimeError):
        await client.post(
            "/api/v1/users",
            json={"email": "ghost@example.org", "password": "LongPassword123!", "role": "viewer"},
            headers={"Authorization": f"Bearer {tokens['access_token']}"},
        )

    async with db_sessionmaker() as observer:
        users = (
            (await observer.execute(select(User).where(User.email == "ghost@example.org")))
            .scalars()
            .all()
        )
        audits = (
            (await observer.execute(select(AuditLog).where(AuditLog.action == "users.create")))
            .scalars()
            .all()
        )
        assert users == [], "user persisted without its audit entry"
        assert audits == []


async def test_login_audit_same_transaction(client, seed_users, db_sessionmaker):
    await login(client, "analyst@example.org", "AnalystPassw0rd!")

    async with db_sessionmaker() as observer:
        audits = (
            (await observer.execute(select(AuditLog).where(AuditLog.action == "auth.login")))
            .scalars()
            .all()
        )
        assert len(audits) == 1
        session_row = (
            await observer.execute(
                select(Session).where(Session.id == uuid.UUID(audits[0].resource_id))
            )
        ).scalar_one_or_none()
        assert session_row is not None and session_row.revoked_at is None


async def test_login_audit_failure_persists_nothing(
    client, seed_users, db_sessionmaker, monkeypatch
):
    async def _broken_audit(*args, **kwargs):
        raise RuntimeError("audit backend down")

    monkeypatch.setattr("app.auth.service.record_audit", _broken_audit)

    with pytest.raises(RuntimeError):
        await client.post(
            "/api/v1/auth/login",
            json={"email": "analyst@example.org", "password": "AnalystPassw0rd!"},
            headers={"Origin": TEST_ORIGIN},
        )

    async with db_sessionmaker() as observer:
        assert (await observer.execute(select(Session))).scalars().all() == []
        assert (await observer.execute(select(RefreshTokenFamily))).scalars().all() == []


async def test_logout_audit_same_transaction(client, seed_users, db_sessionmaker):
    tokens = await login(client, "admin@example.org", "AdminPassw0rd!")
    response = await client.post(
        "/api/v1/auth/logout",
        headers={
            "Origin": TEST_ORIGIN,
            "X-CSRF-Token": tokens["csrf_token"],
            "Authorization": f"Bearer {tokens['access_token']}",
        },
    )
    assert response.status_code == 200

    async with db_sessionmaker() as observer:
        audit = (
            await observer.execute(select(AuditLog).where(AuditLog.action == "auth.logout"))
        ).scalar_one()
        session_row = (
            await observer.execute(
                select(Session).where(Session.id == uuid.UUID(audit.resource_id))
            )
        ).scalar_one()
        assert session_row.revoked_at is not None


async def test_user_creation_audit_atomic(client, seed_users, db_sessionmaker):
    tokens = await login(client, "admin@example.org", "AdminPassw0rd!")
    response = await client.post(
        "/api/v1/users",
        json={"email": "atomic@example.org", "password": "LongPassword123!", "role": "viewer"},
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert response.status_code == 201, response.text
    user_id = response.json()["id"]

    async with db_sessionmaker() as observer:
        audit = (
            await observer.execute(select(AuditLog).where(AuditLog.action == "users.create"))
        ).scalar_one()
        assert audit.resource_id == user_id
        user = (
            await observer.execute(select(User).where(User.id == uuid.UUID(user_id)))
        ).scalar_one()
        assert user.email == "atomic@example.org"


async def test_investigation_creation_audit_atomic(client, seed_users, db_sessionmaker):
    tokens = await login(client, "analyst@example.org", "AnalystPassw0rd!")
    response = await client.post(
        "/api/v1/investigations",
        json={"title": "A2 atomicity"},
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert response.status_code == 201, response.text
    inv_id = response.json()["id"]

    async with db_sessionmaker() as observer:
        audit = (
            await observer.execute(
                select(AuditLog).where(AuditLog.action == "investigations.create")
            )
        ).scalar_one()
        assert audit.resource_id == inv_id
        inv = (
            await observer.execute(
                select(Investigation).where(Investigation.id == uuid.UUID(inv_id))
            )
        ).scalar_one()
        assert inv.title == "A2 atomicity"

import uuid
from datetime import UTC, datetime
from typing import Any, cast

from fastapi import APIRouter
from sqlalchemy import CursorResult, select, update

from app.auth.dependencies import AdminUser, DbSession
from app.core.errors import NotFoundError
from app.core.security import hash_password
from app.models import RefreshTokenFamily, Session, User, UserRole
from app.schemas.auth import SimpleOut, UserCreateIn, UserOut
from app.services.audit import record_audit

router = APIRouter(prefix="/users", tags=["users"])


@router.post("", response_model=UserOut, status_code=201)
async def create_user(
    payload: UserCreateIn,
    admin: AdminUser,
    db: DbSession,
) -> UserOut:
    user_obj, _session = admin
    existing = await db.execute(select(User).where(User.email == payload.email))
    if existing.scalar_one_or_none() is not None:
        from app.core.errors import ConflictError

        raise ConflictError("Email already registered.")
    user = User(
        email=payload.email,
        password_hash=hash_password(payload.password),
        role=UserRole(payload.role),
    )
    db.add(user)
    await db.flush()
    await record_audit(
        db,
        user_id=user_obj.id,
        action="users.create",
        resource_type="user",
        resource_id=str(user.id),
        detail={"role": user.role.value},
    )
    await db.commit()
    return UserOut(
        id=str(user.id), email=user.email, role=user.role.value, is_active=user.is_active
    )


@router.get("", response_model=list[UserOut])
async def list_users(admin: AdminUser, db: DbSession) -> list[UserOut]:
    result = await db.execute(select(User).order_by(User.email))
    return [
        UserOut(id=str(u.id), email=u.email, role=u.role.value, is_active=u.is_active)
        for u in result.scalars()
    ]


@router.patch("/{user_id}/deactivate", response_model=SimpleOut)
async def deactivate_user(user_id: str, admin: AdminUser, db: DbSession) -> SimpleOut:
    admin_obj, _session = admin
    result = await db.execute(select(User).where(User.id == uuid.UUID(user_id)))
    user = result.scalar_one_or_none()
    if user is None:
        raise NotFoundError("User not found.")
    now = datetime.now(UTC)
    user.is_active = False
    family_result = cast(
        "CursorResult[Any]",
        await db.execute(
            update(RefreshTokenFamily)
            .where(RefreshTokenFamily.user_id == user.id, RefreshTokenFamily.revoked_at.is_(None))
            .values(revoked_at=now)
            .execution_options(synchronize_session=False)
        ),
    )
    await db.execute(
        update(Session)
        .where(Session.user_id == user.id, Session.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    await record_audit(
        db,
        user_id=admin_obj.id,
        action="users.deactivate",
        resource_type="user",
        resource_id=user_id,
        detail={"revoked_families": family_result.rowcount},
    )
    await db.commit()
    return SimpleOut(ok=True)

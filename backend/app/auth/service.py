import uuid
from datetime import UTC, datetime, timedelta

from fastapi import Request, Response
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.origin import validate_origin
from app.core.config import get_settings
from app.core.errors import AuthError, ForbiddenError
from app.core.security import (
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    REFRESH_COOKIE_NAME,
    constant_time_equals,
    create_access_token,
    new_opaque_token,
    sha256_hex,
)
from app.core.timeutils import ensure_utc, utcnow
from app.models import RefreshToken, RefreshTokenFamily, Session, User
from app.services.audit import record_audit

# Readable by the SPA at any document path so it can recover the CSRF token
# after a page reload (required to refresh the session).
CSRF_PATH = "/"


def _refresh_expires_at() -> datetime:
    return datetime.now(UTC) + timedelta(days=get_settings().refresh_token_days)


def set_refresh_cookie(response: Response, token: str) -> None:
    settings = get_settings()
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=token,
        max_age=settings.refresh_token_days * 24 * 3600,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/api/v1/auth",
    )


def clear_refresh_cookie(response: Response) -> None:
    response.delete_cookie(key=REFRESH_COOKIE_NAME, path="/api/v1/auth")


async def require_csrf(request: Request, session: Session) -> None:
    validate_origin(request)
    token = request.headers.get(CSRF_HEADER_NAME)
    if not token or session.csrf_hash is None:
        raise ForbiddenError("CSRF token missing.")
    if not constant_time_equals(sha256_hex(token), session.csrf_hash):
        raise ForbiddenError("CSRF token invalid.")


async def issue_csrf_token(db: AsyncSession, session: Session) -> str:
    token = new_opaque_token()
    await db.execute(
        update(Session).where(Session.id == session.id).values(csrf_hash=sha256_hex(token))
    )
    await db.commit()
    session.csrf_hash = sha256_hex(token)
    return token


async def create_login_session(
    db: AsyncSession, *, user: User, request: Request, response: Response
) -> tuple[Session, str]:
    """Create session + refresh token family and set cookies.

    Returns the exact created Session (for access-token issuance) together
    with the CSRF token, so concurrent logins can never be cross-wired via
    an ORDER BY created_at lookup.
    """
    settings = get_settings()
    now = datetime.now(UTC)
    family = RefreshTokenFamily(user_id=user.id)
    db.add(family)
    await db.flush()

    refresh_token = new_opaque_token()
    session = Session(
        user_id=user.id,
        token_family_id=family.id,
        ip=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent", "")[:512],
        idle_expires_at=now + timedelta(hours=settings.session_idle_hours),
        absolute_expires_at=now + timedelta(days=settings.session_absolute_days),
    )
    db.add(session)
    await db.flush()

    db.add(
        RefreshToken(
            session_id=session.id,
            token_family_id=family.id,
            token_hash=sha256_hex(refresh_token),
            expires_at=_refresh_expires_at(),
        )
    )
    user.last_login_at = now
    await record_audit(
        db,
        user_id=user.id,
        action="auth.login",
        resource_type="session",
        resource_id=str(session.id),
        request=request,
    )
    await db.commit()

    csrf_token = await issue_csrf_token(db, session)
    set_refresh_cookie(response, refresh_token)
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        max_age=settings.refresh_token_days * 24 * 3600,
        httponly=False,
        secure=settings.cookie_secure,
        samesite="lax",
        path=CSRF_PATH,
    )
    return session, csrf_token


async def rotate_refresh_token(
    db: AsyncSession, *, request: Request, response: Response, refresh_token: str
) -> tuple[str, str, User, Session]:
    validate_origin(request)
    csrf_header = request.headers.get(CSRF_HEADER_NAME)
    if not csrf_header:
        raise ForbiddenError("CSRF token missing.")

    token_hash = sha256_hex(refresh_token)
    now = datetime.now(UTC)

    row = await db.execute(
        select(RefreshToken).where(RefreshToken.token_hash == token_hash).with_for_update()
    )
    token_row = row.scalar_one_or_none()
    if token_row is None:
        raise AuthError("Invalid refresh token.")

    token_exp = ensure_utc(token_row.expires_at)
    if token_row.revoked_at is not None or token_exp <= now:
        raise AuthError("Refresh token expired or revoked.")

    family_result = await db.execute(
        select(RefreshTokenFamily)
        .where(RefreshTokenFamily.id == token_row.token_family_id)
        .with_for_update()
    )
    family = family_result.scalar_one()
    if family.revoked_at is not None:
        raise AuthError("Refresh token family revoked.")

    if token_row.used_at is not None:
        await _revoke_family(
            db,
            token_row.token_family_id,
            reason="refresh_reuse",
            request=request,
            user_id=family.user_id,
        )
        raise AuthError("Refresh token reuse detected. Session family revoked.")

    session_result = await db.execute(
        select(Session).where(Session.id == token_row.session_id).with_for_update()
    )
    session = session_result.scalar_one()
    csrf_hash = session.csrf_hash
    if csrf_hash is None or not constant_time_equals(sha256_hex(csrf_header), csrf_hash):
        raise ForbiddenError("CSRF token invalid.")
    if (
        session.revoked_at is not None
        or ensure_utc(session.absolute_expires_at) <= now
        or ensure_utc(session.idle_expires_at) <= now
    ):
        raise AuthError("Session expired or revoked.")

    new_refresh = new_opaque_token()
    new_token_row = RefreshToken(
        session_id=session.id,
        token_family_id=token_row.token_family_id,
        token_hash=sha256_hex(new_refresh),
        expires_at=_refresh_expires_at(),
    )
    db.add(new_token_row)
    await db.flush()

    token_row.used_at = now
    token_row.replaced_by_token_id = new_token_row.id

    session.last_refresh_at = now
    session.idle_expires_at = now + timedelta(hours=get_settings().session_idle_hours)

    user_result = await db.execute(select(User).where(User.id == session.user_id))
    user = user_result.scalar_one()
    if not user.is_active:
        raise AuthError("Account disabled.")

    await record_audit(
        db,
        user_id=user.id,
        action="auth.refresh",
        resource_type="session",
        resource_id=str(session.id),
        request=request,
    )
    await db.commit()

    csrf_token = await issue_csrf_token(db, session)
    set_refresh_cookie(response, new_refresh)
    settings = get_settings()
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        max_age=settings.refresh_token_days * 24 * 3600,
        httponly=False,
        secure=settings.cookie_secure,
        samesite="lax",
        path=CSRF_PATH,
    )
    access_token, _ = create_access_token(
        user_id=str(user.id), role=user.role.value, session_id=str(session.id)
    )
    return access_token, csrf_token, user, session


async def _revoke_family(
    db: AsyncSession,
    family_id: uuid.UUID,
    *,
    reason: str,
    request: Request,
    user_id: uuid.UUID | None = None,
) -> None:
    now = utcnow()
    await db.execute(
        update(RefreshTokenFamily)
        .where(RefreshTokenFamily.id == family_id, RefreshTokenFamily.revoked_at.is_(None))
        .values(revoked_at=now, reuse_detected_at=now if reason == "refresh_reuse" else None)
    )
    sessions_result = await db.execute(
        select(Session).where(Session.token_family_id == family_id, Session.revoked_at.is_(None))
    )
    session_ids = [s.id for s in sessions_result.scalars()]
    if session_ids:
        await db.execute(update(Session).where(Session.id.in_(session_ids)).values(revoked_at=now))
    await record_audit(
        db,
        action=f"auth.{reason}",
        resource_type="refresh_token_family",
        resource_id=str(family_id),
        user_id=user_id,
        request=request,
        detail={"revoked_sessions": [str(s) for s in session_ids]},
    )
    await db.commit()


async def revoke_session(db: AsyncSession, *, session_id: uuid.UUID, request: Request) -> None:
    """Revoke the current session and its refresh-token family.

    The token family is 1:1 with the session (one family per login, reused
    by every rotation), so revoking it after the session revocation closes
    the A5-04-01 gap: no refresh-token rows of the logged-out session stay
    unrevoked in the database. Lock order stays compliant with the global
    Token → Family → Session order (Family is acquired before Session).
    """
    now = utcnow()
    result = await db.execute(
        select(Session).where(Session.id == session_id, Session.revoked_at.is_(None))
    )
    session = result.scalar_one_or_none()
    if session is None:
        return
    await db.execute(
        update(RefreshTokenFamily)
        .where(
            RefreshTokenFamily.id == session.token_family_id,
            RefreshTokenFamily.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )
    session.revoked_at = now
    await record_audit(
        db,
        user_id=session.user_id,
        action="auth.logout",
        resource_type="session",
        resource_id=str(session_id),
        request=request,
        detail={"revoked_family_id": str(session.token_family_id)},
    )
    await db.commit()


async def revoke_all_user_sessions(
    db: AsyncSession, *, user_id: uuid.UUID, request: Request
) -> int:
    now = utcnow()
    sessions_result = await db.execute(
        select(Session).where(Session.user_id == user_id, Session.revoked_at.is_(None))
    )
    sessions = sessions_result.scalars().all()
    family_ids = list({s.token_family_id for s in sessions})
    if family_ids:
        await db.execute(
            update(RefreshTokenFamily)
            .where(RefreshTokenFamily.id.in_(family_ids), RefreshTokenFamily.revoked_at.is_(None))
            .values(revoked_at=now)
        )
    if sessions:
        await db.execute(
            update(Session).where(Session.id.in_([s.id for s in sessions])).values(revoked_at=now)
        )
    await record_audit(
        db,
        user_id=user_id,
        action="auth.logout_all",
        resource_type="user",
        resource_id=str(user_id),
        request=request,
        detail={"sessions": len(sessions)},
    )
    await db.commit()
    return len(sessions)


async def get_user_by_email(db: AsyncSession, email: str) -> User | None:
    result = await db.execute(select(User).where(User.email == email))
    return result.scalar_one_or_none()

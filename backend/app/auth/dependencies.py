import uuid
from typing import Annotated

from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import AuthError, ForbiddenError
from app.core.security import decode_access_token
from app.core.timeutils import ensure_utc, utcnow
from app.db.session import get_session
from app.models import Investigation, InvestigationMember, Session, User, UserRole

_bearer = HTTPBearer(auto_error=False)

DbSession = Annotated[AsyncSession, Depends(get_session)]


async def get_current_user(
    db: DbSession,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> tuple[User, Session]:
    if credentials is None:
        raise AuthError("Authentication required.")
    try:
        payload = decode_access_token(credentials.credentials)
    except Exception as exc:
        raise AuthError("Invalid or expired access token.") from exc

    user_id = payload.get("sub")
    session_id = payload.get("sid")
    if not isinstance(user_id, str) or not isinstance(session_id, str):
        raise AuthError("Invalid token payload.")

    result = await db.execute(select(Session).where(Session.id == uuid.UUID(session_id)))
    session = result.scalar_one_or_none()
    now = utcnow()
    if session is None or session.revoked_at is not None:
        raise AuthError("Session revoked or not found.")
    idle_exp = ensure_utc(session.idle_expires_at)
    abs_exp = ensure_utc(session.absolute_expires_at)
    if idle_exp <= now or abs_exp <= now:
        raise AuthError("Session expired.")

    user_result = await db.execute(select(User).where(User.id == uuid.UUID(user_id)))
    user = user_result.scalar_one_or_none()
    if user is None or not user.is_active:
        raise AuthError("Account disabled or not found.")
    if str(user.id) != user_id:
        raise AuthError("Token mismatch.")

    return user, session


CurrentUser = Annotated[tuple[User, Session], Depends(get_current_user)]


def require_roles(*roles: UserRole):
    async def dependency(current: CurrentUser) -> tuple[User, Session]:
        user, _session = current
        if user.role not in roles:
            raise ForbiddenError("Insufficient role.")
        return current

    return dependency


AdminUser = Annotated[tuple[User, Session], Depends(require_roles(UserRole.admin))]
AnalystUser = Annotated[
    tuple[User, Session], Depends(require_roles(UserRole.admin, UserRole.analyst))
]


async def require_investigation_access(
    db: DbSession, current: CurrentUser, investigation_id: uuid.UUID, write: bool = False
) -> Investigation:
    user, _session = current
    result = await db.execute(
        select(Investigation).where(Investigation.id == investigation_id)
    )
    investigation = result.scalar_one_or_none()
    if investigation is None:
        raise AuthError("Investigation not found.", status_code=404)  # type: ignore[call-arg]

    if user.role == UserRole.admin:
        return investigation

    member_result = await db.execute(
        select(InvestigationMember).where(
            InvestigationMember.investigation_id == investigation_id,
            InvestigationMember.user_id == user.id,
        )
    )
    member = member_result.scalar_one_or_none()
    if member is None:
        raise ForbiddenError("Not a member of this investigation.")
    if write and user.role == UserRole.viewer and member.role == UserRole.viewer:
        raise ForbiddenError("Read-only access to this investigation.")
    return investigation

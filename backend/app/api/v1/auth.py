from fastapi import APIRouter, Request, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import service as auth_service
from app.auth.dependencies import CurrentUser, DbSession
from app.auth.origin import validate_origin
from app.auth.ratelimit import check_login_rate_limit
from app.core.config import get_settings
from app.core.errors import AuthError
from app.core.security import (
    REFRESH_COOKIE_NAME,
    create_access_token,
    verify_password,
)
from app.models import Session, User
from app.schemas.auth import AccessOut, LoginIn, MeOut, SimpleOut

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=AccessOut)
async def login(
    payload: LoginIn,
    request: Request,
    response: Response,
    db: DbSession,
) -> AccessOut:
    validate_origin(request)
    await check_login_rate_limit(request, payload.email)
    result = await db.execute(select(User).where(User.email == payload.email))
    user = result.scalar_one_or_none()
    if (
        user is None
        or not verify_password(payload.password, user.password_hash)
        or not user.is_active
    ):
        raise AuthError("Invalid credentials.")

    csrf = await auth_service.create_login_session(
        db, user=user, request=request, response=response
    )
    del csrf
    access_token = await _issue_access_for_latest_session(db, user)
    return AccessOut(access_token=access_token, expires_in=get_settings().access_token_minutes * 60)


async def _issue_access_for_latest_session(db: AsyncSession, user: User) -> str:
    result = await db.execute(
        select(Session).where(Session.user_id == user.id).order_by(Session.created_at.desc())
    )
    session = result.scalars().first()
    if session is None:
        raise AuthError("Session creation failed.")
    token, _ = create_access_token(
        user_id=str(user.id), role=user.role.value, session_id=str(session.id)
    )
    return token


@router.post("/refresh", response_model=AccessOut)
async def refresh(
    request: Request,
    response: Response,
    db: DbSession,
) -> AccessOut:
    refresh_token = request.cookies.get(REFRESH_COOKIE_NAME)
    if not refresh_token:
        raise AuthError("Missing refresh token.")
    access_token, _csrf, _user, _session = await auth_service.rotate_refresh_token(
        db, request=request, response=response, refresh_token=refresh_token
    )
    return AccessOut(access_token=access_token, expires_in=get_settings().access_token_minutes * 60)


@router.post("/csrf")
async def issue_csrf(
    request: Request, current: CurrentUser, db: DbSession
) -> dict[str, str]:
    _user, session = current
    validate_origin(request)
    token = await auth_service.issue_csrf_token(db, session)
    return {"csrf_token": token}


@router.post("/logout", response_model=SimpleOut)
async def logout(
    request: Request, response: Response, current: CurrentUser, db: DbSession
) -> SimpleOut:
    _user, session = current
    validate_origin(request)
    await auth_service.require_csrf(request, session)
    await auth_service.revoke_session(db, session_id=session.id, request=request)
    auth_service.clear_refresh_cookie(response)
    return SimpleOut(ok=True)


@router.post("/logout-all", response_model=SimpleOut)
async def logout_all(
    request: Request, response: Response, current: CurrentUser, db: DbSession
) -> SimpleOut:
    user, session = current
    validate_origin(request)
    await auth_service.require_csrf(request, session)
    await auth_service.revoke_all_user_sessions(db, user_id=user.id, request=request)
    auth_service.clear_refresh_cookie(response)
    return SimpleOut(ok=True)


@router.get("/me", response_model=MeOut)
async def me(current: CurrentUser) -> MeOut:
    user, _session = current
    return MeOut(id=str(user.id), email=user.email, role=user.role.value)

import logging

from fastapi import APIRouter, Request, Response
from sqlalchemy import select

from app.auth import service as auth_service
from app.auth.dependencies import CurrentUser, DbSession
from app.auth.origin import validate_origin
from app.auth.ratelimit import (
    LoginRateLimitedError,
    check_login_rate_limit,
    record_failed_login,
)
from app.core.config import get_settings
from app.core.errors import AuthError
from app.core.security import (
    DUMMY_PASSWORD_HASH,
    REFRESH_COOKIE_NAME,
    create_access_token,
    verify_password,
)
from app.models import User
from app.schemas.auth import AccessOut, LoginIn, MeOut, SimpleOut
from app.services.audit import record_audit

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=AccessOut)
async def login(
    payload: LoginIn,
    request: Request,
    response: Response,
    db: DbSession,
) -> AccessOut:
    validate_origin(request)
    try:
        await check_login_rate_limit(request, payload.email)
    except LoginRateLimitedError as exc:
        # Forensic trace (A5-04-03): persist one audit event only for the
        # first block of a rate-limit window. Repeated 429s are not written
        # one-by-one, so an attacker cannot amplify database writes. No
        # credential, email or token is ever stored; the IP follows the
        # existing audit convention. An audit failure must never mask the 429.
        if exc.first_block:
            try:
                settings = get_settings()
                await record_audit(
                    db,
                    action="auth.login_blocked",
                    resource_type="login",
                    detail={
                        "reason": "rate_limited",
                        "window_s": settings.login_rate_limit_ip_window_s,
                    },
                    request=request,
                )
                await db.commit()
            except Exception:
                logger.warning("Could not persist auth.login_blocked audit event.")
        raise
    result = await db.execute(select(User).where(User.email == payload.email))
    user = result.scalar_one_or_none()
    if user is None:
        # Unknown account: run one Argon2id verification against the dummy
        # hash so the work factor matches the "wrong password" path and
        # account existence cannot be inferred from response timing, then
        # count the failure against the (normalized, opaque) account key.
        verify_password(payload.password, DUMMY_PASSWORD_HASH)
        await record_failed_login(payload.email)
        raise AuthError("Invalid credentials.")
    if not verify_password(payload.password, user.password_hash) or not user.is_active:
        await record_failed_login(payload.email)
        raise AuthError("Invalid credentials.")

    session, _csrf = await auth_service.create_login_session(
        db, user=user, request=request, response=response
    )
    access_token, _ = create_access_token(
        user_id=str(user.id), role=user.role.value, session_id=str(session.id)
    )
    return AccessOut(access_token=access_token, expires_in=get_settings().access_token_minutes * 60)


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

import logging
from typing import Any

from fastapi import Request

from app.core.config import get_settings
from app.core.errors import AppError
from app.db.redis import get_redis

logger = logging.getLogger(__name__)

UNAVAILABLE_MESSAGE = "Login temporarily unavailable. Try again later."


async def check_login_rate_limit(
    request: Request, username: str, redis: Any | None = None
) -> None:
    """Fixed-window login rate limiting, separate per IP and per account.

    Fail closed: if Redis is unavailable or errors during the check, login
    is refused with a temporary 503 (never allowed unthrottled, never
    revealing whether the account exists). Counters are never reset on
    error; no credentials are logged.
    """
    settings = get_settings()
    if redis is None:
        try:
            redis = get_redis()
        except Exception:
            logger.warning("Redis unavailable: refusing login (rate limiter down).")
            raise AppError(UNAVAILABLE_MESSAGE, status_code=503) from None

    ip = request.client.host if request.client else "unknown"
    ip_key = f"login:ip:{ip}"
    user_key = f"login:user:{username}"

    try:
        ip_count = await redis.incr(ip_key)
        if ip_count == 1:
            await redis.expire(ip_key, settings.login_rate_limit_ip_window_s)
        user_count = await redis.incr(user_key)
        if user_count == 1:
            await redis.expire(user_key, settings.login_rate_limit_user_window_s)
    except Exception:
        logger.warning("Redis error during login rate limiting check; refusing login.")
        raise AppError(UNAVAILABLE_MESSAGE, status_code=503) from None

    if ip_count > settings.login_rate_limit_ip or user_count > settings.login_rate_limit_user:
        raise AppError("Too many login attempts. Try again later.", status_code=429)

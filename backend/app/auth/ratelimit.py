import logging
from collections.abc import Awaitable
from typing import Any, cast

from fastapi import Request

from app.auth.clientip import get_client_ip
from app.core.config import get_settings
from app.core.errors import AppError
from app.db.redis import get_redis

logger = logging.getLogger(__name__)

UNAVAILABLE_MESSAGE = "Login temporarily unavailable. Try again later."

# Atomic INCR + EXPIRE repair: the counter is incremented and, whenever the
# key is observed without a TTL (fresh key or a key left permanent by an
# earlier partial failure), the expiry is set in the same atomic script so
# no rate-limit key can remain permanent.
RATE_LIMIT_SCRIPT = """
local current = redis.call('INCR', KEYS[1])
if redis.call('TTL', KEYS[1]) < 0 then
    redis.call('EXPIRE', KEYS[1], ARGV[1])
end
return current
"""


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

    ip = get_client_ip(request)
    ip_key = f"login:ip:{ip}"
    user_key = f"login:user:{username}"

    try:
        ip_count = int(
            await cast(
                "Awaitable[int]",
                redis.eval(
                    RATE_LIMIT_SCRIPT,
                    1,
                    ip_key,
                    str(settings.login_rate_limit_ip_window_s),
                ),
            )
        )
        user_count = int(
            await cast(
                "Awaitable[int]",
                redis.eval(
                    RATE_LIMIT_SCRIPT,
                    1,
                    user_key,
                    str(settings.login_rate_limit_user_window_s),
                ),
            )
        )
    except Exception:
        logger.warning("Redis error during login rate limiting check; refusing login.")
        raise AppError(UNAVAILABLE_MESSAGE, status_code=503) from None

    if ip_count > settings.login_rate_limit_ip or user_count > settings.login_rate_limit_user:
        raise AppError("Too many login attempts. Try again later.", status_code=429)

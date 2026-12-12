import hashlib
import hmac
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


class LoginRateLimitedError(AppError):
    """Raised when the login rate limit blocks the attempt (HTTP 429).

    Carries the observed counter values so the caller can distinguish the
    first block of a window (worth a single persistent audit event) from
    the repeated blocks that follow (which must not be written one-by-one,
    to avoid database-write amplification).
    """

    status_code = 429
    code = "rate_limited"

    def __init__(self, ip_count: int, user_count: int, first_block: bool) -> None:
        super().__init__("Too many login attempts. Try again later.", status_code=429)
        self.ip_count = ip_count
        self.user_count = user_count
        self.first_block = first_block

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


def account_key(username: str) -> str:
    """Opaque, normalized identifier for the per-account failure counter.

    The email is normalized (trim + lowercase) so case variants converge on
    the same counter, then hashed — HMAC-SHA256 with the dedicated
    LONEWOLF_REDIS_KEY_HMAC_SECRET when configured, plain SHA-256 otherwise —
    so no email ever appears in a Redis key name and the key length is
    constant.
    """
    normalized = username.strip().lower()
    secret = get_settings().redis_key_hmac_secret
    if secret:
        digest = hmac.new(secret.encode(), normalized.encode(), hashlib.sha256).hexdigest()
    else:
        digest = hashlib.sha256(normalized.encode()).hexdigest()
    return f"login:user:{digest}"


async def check_login_rate_limit(
    request: Request, username: str, redis: Any | None = None
) -> None:
    """Fixed-window login rate limiting, per IP and per account.

    The IP counter is incremented for every attempt (successful logins
    included) and throttles repeated attempts from the same address. The
    account counter tracks failed authentication attempts only: here it is
    read (GET), never incremented, so legitimate successful logins can never
    consume it; failures are counted by ``record_failed_login`` after
    credential verification fails.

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

    ipk = f"login:ip:{get_client_ip(request)}"
    ak = account_key(username)

    try:
        ip_count = int(
            await cast(
                "Awaitable[int]",
                redis.eval(
                    RATE_LIMIT_SCRIPT,
                    1,
                    ipk,
                    str(settings.login_rate_limit_ip_window_s),
                ),
            )
        )
        raw = await cast("Awaitable[int | str | None]", redis.get(ak))
        user_count = int(raw) if raw is not None else 0
    except Exception:
        logger.warning("Redis error during login rate limiting check; refusing login.")
        raise AppError(UNAVAILABLE_MESSAGE, status_code=503) from None

    if ip_count > settings.login_rate_limit_ip or user_count >= settings.login_rate_limit_user:
        first_block = ip_count == settings.login_rate_limit_ip + 1 or (
            user_count == settings.login_rate_limit_user
        )
        raise LoginRateLimitedError(ip_count, user_count, first_block)


async def record_failed_login(username: str, redis: Any | None = None) -> None:
    """Atomically count a failed authentication attempt for the account.

    Uses the same atomic INCR + EXPIRE-repair script as the IP counter, so
    the failure counter always carries a TTL and auto-expires at the end of
    the window (no permanent lockout). Best-effort by design: it runs after
    credential verification has already failed, so a transient Redis error
    must not turn the 401 into a 5xx — the warning is logged and the 401
    proceeds. While Redis is degraded the fail-closed check still refuses
    logins, so no unthrottled window opens.
    """
    settings = get_settings()
    if redis is None:
        try:
            redis = get_redis()
        except Exception:
            logger.warning("Redis unavailable: failed-login counter not updated.")
            return
    try:
        await cast(
            "Awaitable[int]",
            redis.eval(
                RATE_LIMIT_SCRIPT,
                1,
                account_key(username),
                str(settings.login_rate_limit_user_window_s),
            ),
        )
    except Exception:
        logger.warning("Redis error recording failed login; counter not updated.")

import hashlib
import hmac
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Final

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from app.core.config import get_settings

_ph = PasswordHasher()

# One Argon2id hash of a random value, computed once at import time with the
# same PasswordHasher (and therefore the same parameters) used for real
# password hashes. It equalizes the work factor of the "unknown account"
# login path so account existence cannot be inferred from response timing;
# no secret material is embedded in the source.
DUMMY_PASSWORD_HASH: Final[str] = _ph.hash(secrets.token_urlsafe(32))

JWT_ISSUER: Final[str] = "lonewolf-osint"
JWT_AUDIENCE: Final[str] = "lonewolf-osint-api"

REFRESH_COOKIE_NAME = "lw_refresh"
CSRF_COOKIE_NAME = "lw_csrf"
CSRF_HEADER_NAME = "X-CSRF-Token"


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _ph.verify(password_hash, password)
    except VerifyMismatchError:
        return False
    except Exception:
        return False


def new_opaque_token() -> str:
    return secrets.token_urlsafe(32)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def create_access_token(*, user_id: str, role: str, session_id: str) -> tuple[str, datetime]:
    settings = get_settings()
    now = datetime.now(UTC)
    expires = now + timedelta(minutes=settings.access_token_minutes)
    payload = {
        "sub": user_id,
        "role": role,
        "sid": session_id,
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int(expires.timestamp()),
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
    }
    token = jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)
    return token, expires


def decode_access_token(token: str) -> dict[str, object]:
    settings = get_settings()
    # algorithms is pinned (no "none", no algorithm confusion); issuer and
    # audience are validated so tokens minted for another context are
    # rejected. Missing iss/aud claims fail validation.
    return jwt.decode(
        token,
        settings.jwt_secret,
        algorithms=[settings.jwt_algorithm],
        issuer=JWT_ISSUER,
        audience=JWT_AUDIENCE,
    )

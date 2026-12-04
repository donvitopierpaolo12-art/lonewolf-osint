from urllib.parse import urlsplit

from fastapi import Request

from app.core.config import get_settings
from app.core.errors import ForbiddenError

OriginTuple = tuple[str, str, int]


def parse_origin(url: str) -> OriginTuple | None:
    """Extract (scheme, hostname, port) exactly; None if malformed."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    if port is None:
        port = 443 if parts.scheme == "https" else 80
    return (parts.scheme, parts.hostname.lower(), port)


def _allowed_origins() -> set[OriginTuple]:
    allowed: set[OriginTuple] = set()
    for candidate in get_settings().allowed_origins:
        parsed = parse_origin(candidate)
        if parsed is not None:
            allowed.add(parsed)
    return allowed


def validate_origin(request: Request) -> str:
    """Require a same-site Origin or Referer for cookie-authenticated requests.

    Comparison is exact on scheme, hostname and port; look-alike hostnames
    and different ports are rejected.
    """
    allowed = _allowed_origins()
    origin = request.headers.get("origin")
    if origin:
        parsed = parse_origin(origin)
        if parsed is None or parsed not in allowed:
            raise ForbiddenError("Origin not allowed.")
        return origin
    referer = request.headers.get("referer")
    if referer:
        parsed = parse_origin(referer)
        if parsed is None or parsed not in allowed:
            raise ForbiddenError("Referer origin not allowed.")
        return referer
    raise ForbiddenError("Origin or Referer required for cookie-authenticated requests.")

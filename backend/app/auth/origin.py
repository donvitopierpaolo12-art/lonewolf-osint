from fastapi import Request

from app.core.config import get_settings
from app.core.errors import ForbiddenError


def validate_origin(request: Request) -> str:
    settings = get_settings()
    origin = request.headers.get("origin")
    referer = request.headers.get("referer")
    if origin:
        if origin not in settings.allowed_origins:
            raise ForbiddenError("Origin not allowed.")
        return origin
    if referer:
        for allowed in settings.allowed_origins:
            if referer.startswith(allowed):
                return referer
        raise ForbiddenError("Referer origin not allowed.")
    raise ForbiddenError("Origin or Referer required for cookie-authenticated requests.")

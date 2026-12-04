from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.router import api_router
from app.core.config import get_settings
from app.core.errors import register_error_handlers
from app.db.redis import close_redis
from app.db.session import dispose_engine


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    settings = get_settings()
    if settings.bootstrap_admin_email and settings.bootstrap_admin_password:
        await _bootstrap_admin()
    yield
    await dispose_engine()
    await close_redis()


async def _bootstrap_admin() -> None:
    from sqlalchemy import func, select

    from app.core.security import hash_password
    from app.db.session import get_sessionmaker
    from app.models import User, UserRole

    async with get_sessionmaker()() as db:
        count = await db.scalar(select(func.count()).select_from(User))
        if count and count > 0:
            return
        settings = get_settings()
        db.add(
            User(
                email=settings.bootstrap_admin_email,  # type: ignore[arg-type]
                password_hash=hash_password(settings.bootstrap_admin_password or ""),
                role=UserRole.admin,
            )
        )
        await db.commit()


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        lifespan=lifespan,
        docs_url="/api/docs" if settings.environment == "development" else None,
        redoc_url=None,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-CSRF-Token"],
        max_age=600,
    )
    register_error_handlers(app)
    app.include_router(api_router, prefix=settings.api_v1_prefix)
    return app


app = create_app()

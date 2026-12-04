import os
from collections.abc import AsyncGenerator

os.environ["LONEWOLF_JWT_SECRET"] = "test-secret-0123456789abcdef0123456789abcdef"
os.environ["LONEWOLF_DATABASE_URL"] = "sqlite+aiosqlite:///:memory:"
# Tests must never reach a real Redis: an unreachable URL keeps the rate
# limiter fail-open and the readiness check deterministic.
os.environ["LONEWOLF_REDIS_URL"] = "redis://localhost:6390/9"

import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core.security import hash_password
from app.db.base import Base
from app.db.session import get_session
from app.main import create_app
from app.models import User, UserRole

TEST_ORIGIN = "http://localhost:5173"
TEST_DATABASE_URL = os.environ.get(
    "LONEWOLF_TEST_DATABASE_URL", "sqlite+aiosqlite:///:memory:"
)


@pytest_asyncio.fixture
async def db_engine() -> AsyncGenerator:
    engine = create_async_engine(TEST_DATABASE_URL)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


@pytest_asyncio.fixture
async def db_sessionmaker(db_engine) -> async_sessionmaker:
    return async_sessionmaker(db_engine, expire_on_commit=False)


@pytest_asyncio.fixture
async def seed_users(db_sessionmaker) -> dict[str, User]:
    async with db_sessionmaker() as session:
        admin = User(
            email="admin@example.org",
            password_hash=hash_password("AdminPassw0rd!"),
            role=UserRole.admin,
        )
        analyst = User(
            email="analyst@example.org",
            password_hash=hash_password("AnalystPassw0rd!"),
            role=UserRole.analyst,
        )
        viewer = User(
            email="viewer@example.org",
            password_hash=hash_password("ViewerPassw0rd!"),
            role=UserRole.viewer,
        )
        session.add_all([admin, analyst, viewer])
        await session.commit()
        return {"admin": admin, "analyst": analyst, "viewer": viewer}


@pytest_asyncio.fixture
async def client(db_sessionmaker, seed_users) -> AsyncGenerator[AsyncClient, None]:
    app = create_app()

    async def override_get_session() -> AsyncGenerator:
        async with db_sessionmaker() as session:
            yield session

    app.dependency_overrides[get_session] = override_get_session
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


def extract_cookie(response, name: str) -> str:
    for header in response.headers.get_list("set-cookie"):
        parts = header.split(";")[0].split("=", 1)
        if parts[0].strip() == name:
            return parts[1]
    raise AssertionError(f"cookie {name} not found in response")


async def login(client: AsyncClient, email: str, password: str) -> dict:
    response = await client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
        headers={"Origin": TEST_ORIGIN},
    )
    assert response.status_code == 200, response.text
    return {
        "access_token": response.json()["access_token"],
        "refresh_token": extract_cookie(response, "lw_refresh"),
        "csrf_token": extract_cookie(response, "lw_csrf"),
    }

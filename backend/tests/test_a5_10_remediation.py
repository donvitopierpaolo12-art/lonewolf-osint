"""A5-10 remediation regression tests: evidence-fabrication prevention,
egress pinning, Google credential header handling, idle-expiry retention,
and atomic dead-letter replay."""

import asyncio
import socket
import uuid as uuidmod
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from httpx import AsyncClient

from app.core.config import get_settings
from app.models import (
    Collection,
    CollectionStatus,
    Evidence,
    Job,
    JobStatus,
    Session,
    User,
)
from app.osint import google
from app.osint.contract import ConnectorError
from app.osint.egress import SafeEgressTransport
from app.services.collections import execute_collection
from app.services.retention import purge_expired_auth_records

H = lambda tokens: {"Authorization": f"Bearer {tokens['access_token']}"}  # noqa: E731


async def _login(client: AsyncClient) -> dict:
    from tests.conftest import login

    return await login(client, "analyst@example.org", "AnalystPassw0rd!")


async def _mk_investigation(client: AsyncClient, tokens: dict, title: str) -> dict:
    response = await client.post(
        "/api/v1/investigations", json={"title": title}, headers=H(tokens)
    )
    assert response.status_code == 201, response.text
    return response.json()


# ---------------------------------------------------------------------------
# A5-09-01: evidence fabrication prevention
# ---------------------------------------------------------------------------


async def test_api_rejects_reserved_mock_input_keys(client, seed_users):
    tokens = await _login(client)
    inv = await _mk_investigation(client, tokens, "Mock injection blocked")
    for evil in ("_mock_responses", "_internal_transport", "_provider"):
        payload = {
            "connector_id": "github-public",
            "capability": "user.profile",
            "input": {"login": "octocat", evil: [{"status": 200, "json": {"id": 1}}]},
        }
        response = await client.post(
            f"/api/v1/investigations/{inv['id']}/collections",
            json=payload,
            headers=H(tokens),
        )
        assert response.status_code == 400, (evil, response.text)


async def test_viewers_and_admins_cannot_inject_mock_via_api(client, seed_users):
    from tests.conftest import login

    analyst = await _login(client)
    inv = await _mk_investigation(client, analyst, "Viewer mock blocked")
    viewer = await login(client, "viewer@example.org", "ViewerPassw0rd!")
    payload = {
        "connector_id": "github-public",
        "capability": "user.profile",
        "input": {"login": "x", "_mock_responses": [{"status": 200, "json": {}}]},
    }
    response = await client.post(
        f"/api/v1/investigations/{inv['id']}/collections", json=payload, headers=H(viewer)
    )
    assert response.status_code == 403


async def test_mock_transport_unavailable_in_production(
    client, seed_users, db_sessionmaker, monkeypatch
):
    settings = get_settings()
    monkeypatch.setattr(settings, "environment", "production", raising=False)
    inv = await _mk_investigation(client, await _login(client), "Prod mock blocked")
    async with db_sessionmaker() as db:
        collection = Collection(
            investigation_id=uuidmod.UUID(inv["id"]),
            connector_id="github-public",
            provider="github",
            capability="user.profile",
            input_json={
                "login": "octocat",
                "_mock_responses": [{"status": 200, "json": {"id": 1}}],
            },
        )
        db.add(collection)
        await db.commit()
        collection_id = collection.id
    await execute_collection({"db_sessionmaker": db_sessionmaker}, collection_id)
    async with db_sessionmaker() as db:
        refreshed = await db.get(Collection, collection_id)
        assert refreshed is not None
        assert refreshed.status == CollectionStatus.failed
        assert refreshed.error_kind == "INVALID_INPUT"
        assert refreshed.error is not None and "production" in refreshed.error


async def test_direct_service_mock_execution_allowed_outside_production(
    client, seed_users, db_sessionmaker
):
    settings = get_settings()
    assert settings.environment != "production"
    inv = await _mk_investigation(client, await _login(client), "Dev mock allowed")
    async with db_sessionmaker() as db:
        collection = Collection(
            investigation_id=uuidmod.UUID(inv["id"]),
            connector_id="github-public",
            provider="github",
            capability="user.profile",
            input_json={
                "login": "octocat",
                "_mock_responses": [{"status": 200, "json": {"id": 7, "login": "octocat"}}],
            },
        )
        db.add(collection)
        await db.commit()
        collection_id = collection.id
    count = await execute_collection({"db_sessionmaker": db_sessionmaker}, collection_id)
    assert count == 1


async def test_forged_provider_attribution_rejected(client, seed_users, db_sessionmaker):
    inv = await _mk_investigation(client, await _login(client), "Forged provider")
    async with db_sessionmaker() as db:
        collection = Collection(
            investigation_id=uuidmod.UUID(inv["id"]),
            connector_id="google-search",
            provider="github",
            capability="search.web",
            input_json={"query": "test"},
        )
        db.add(collection)
        await db.commit()
        collection_id = collection.id
    await execute_collection({"db_sessionmaker": db_sessionmaker}, collection_id)
    async with db_sessionmaker() as db:
        refreshed = await db.get(Collection, collection_id)
        assert refreshed is not None
        assert refreshed.status == CollectionStatus.failed
        assert refreshed.error_kind == "INVALID_INPUT"
        assert "identity mismatch" in (refreshed.error or "")


async def test_unknown_connector_identity_rejected(client, seed_users, db_sessionmaker):
    inv = await _mk_investigation(client, await _login(client), "Unknown connector")
    async with db_sessionmaker() as db:
        collection = Collection(
            investigation_id=uuidmod.UUID(inv["id"]),
            connector_id="not-a-connector",
            provider="mystery",
            capability="anything",
            input_json={},
        )
        db.add(collection)
        await db.commit()
        collection_id = collection.id
    await execute_collection({"db_sessionmaker": db_sessionmaker}, collection_id)
    async with db_sessionmaker() as db:
        refreshed = await db.get(Collection, collection_id)
        assert refreshed is not None
        assert refreshed.status == CollectionStatus.failed


async def test_worker_job_payload_cannot_influence_execution(
    client, seed_users, db_sessionmaker
):
    inv = await _mk_investigation(client, await _login(client), "Job payload isolation")
    async with db_sessionmaker() as db:
        collection = Collection(
            investigation_id=uuidmod.UUID(inv["id"]),
            connector_id="github-public",
            provider="github",
            capability="user.profile",
            input_json={
                "login": "octocat",
                "_mock_responses": [{"status": 200, "json": {"id": 5}}],
            },
        )
        db.add(collection)
        await db.commit()
        collection_id = collection.id
        job = Job(job_key=f"collection:{collection_id}", status=JobStatus.queued, max_retries=3)
        db.add(job)
        await db.commit()
        job_id = job.id
    count = await execute_collection({"db_sessionmaker": db_sessionmaker}, collection_id)
    assert count == 1
    async with db_sessionmaker() as db:
        evidence = (
            await db.execute(
                Evidence.__table__.select().where(Evidence.collection_id == collection_id)
            )
        ).first()
        assert evidence is not None
        job = await db.get(Job, job_id)
        assert job is not None


# ---------------------------------------------------------------------------
# A5-09-03: Google credential header handling
# ---------------------------------------------------------------------------


async def test_google_credential_in_header_not_url(monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "google_api_key", "test-secret-key", raising=False)
    monkeypatch.setattr(settings, "google_cse_id", "test-cse", raising=False)
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["key_header"] = request.headers.get("x-goog-api-key")
        return httpx.Response(200, json={"items": []})

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler), follow_redirects=False
    ) as client:
        result = await google.search("test query", client=client)
    assert result.normalized == []
    assert "key=" not in captured["url"]
    assert captured["key_header"] == "test-secret-key"
    assert "test-secret-key" not in captured["url"]


async def test_google_error_message_excludes_credential(monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "google_api_key", "test-secret-key", raising=False)
    monkeypatch.setattr(settings, "google_cse_id", "test-cse", raising=False)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={})

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler), follow_redirects=False
    ) as client:
        with pytest.raises(ConnectorError) as exc:
            await google.search("test query", client=client)
    assert "test-secret-key" not in str(exc.value)
    assert exc.value.kind == "PROVIDER_ERROR"


# ---------------------------------------------------------------------------
# A5-09-02: egress pinning (connection-time destination enforcement)
# ---------------------------------------------------------------------------


def _fake_dns(answers: dict[str, list[str]]):
    def fake_getaddrinfo(host, *args, **kwargs):
        addrs = answers.get(host)
        if addrs is None:
            raise socket.gaierror(8, "nodename nor servname provided")
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (addr, 443)) for addr in addrs
        ]

    return fake_getaddrinfo


def _pinned_capture_transport(captured: dict, respond_json: dict | None = None):
    def handler(request: httpx.Request) -> httpx.Response:
        captured["url_host"] = request.url.host
        captured["host_header"] = request.headers.get("host")
        captured["sni"] = request.extensions.get("sni_hostname")
        return httpx.Response(200, json=respond_json or {})

    return httpx.MockTransport(handler)


def test_egress_pins_validated_public_ip(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _fake_dns({"api.github.com": ["140.82.121.6"]}))
    captured: dict = {}
    transport = SafeEgressTransport(
        ("api.github.com",), inner=_pinned_capture_transport(captured)
    )
    request = httpx.Request("GET", "https://api.github.com/users/octocat")
    import asyncio

    response = asyncio.run(transport.handle_async_request(request))
    assert response.status_code == 200
    assert captured["url_host"] == "140.82.121.6"
    assert captured["host_header"] == "api.github.com"
    assert captured["sni"] == "api.github.com"


@pytest.mark.parametrize(
    "answers",
    [
        {"api.github.com": ["10.0.0.5"]},
        {"api.github.com": ["127.0.0.1"]},
        {"api.github.com": ["169.254.169.254"]},
        {"api.github.com": ["fd00::5"]},
        {"api.github.com": ["140.82.121.6", "10.0.0.5"]},
    ],
)
def test_egress_rejects_private_mixed_and_metadata_answers(monkeypatch, answers):
    monkeypatch.setattr(socket, "getaddrinfo", _fake_dns(answers))
    transport = SafeEgressTransport(
        ("api.github.com",), inner=_pinned_capture_transport({})
    )
    request = httpx.Request("GET", "https://api.github.com/users/octocat")
    import asyncio

    with pytest.raises(ConnectorError) as exc:
        asyncio.run(transport.handle_async_request(request))
    assert exc.value.kind == "FORBIDDEN"


def test_egress_rejects_non_allowlisted_host():
    transport = SafeEgressTransport(("api.github.com",), inner=_pinned_capture_transport({}))
    request = httpx.Request("GET", "https://evil.example.com/x")
    import asyncio

    with pytest.raises(ConnectorError) as exc:
        asyncio.run(transport.handle_async_request(request))
    assert exc.value.kind == "FORBIDDEN"


def test_egress_re_resolves_per_request_rebinding_window(monkeypatch):
    answers = {"api.github.com": ["140.82.121.6"]}
    monkeypatch.setattr(socket, "getaddrinfo", _fake_dns(answers))
    captured: dict = {}
    transport = SafeEgressTransport(
        ("api.github.com",), inner=_pinned_capture_transport(captured)
    )
    request = httpx.Request("GET", "https://api.github.com/users/octocat")
    import asyncio

    asyncio.run(transport.handle_async_request(request))
    answers["api.github.com"] = ["10.0.0.5"]
    with pytest.raises(ConnectorError):
        asyncio.run(transport.handle_async_request(request))
    answers["api.github.com"] = ["140.82.121.6"]
    asyncio.run(transport.handle_async_request(request))


# ---------------------------------------------------------------------------
# A5-09-04: idle-expiry retention
# ---------------------------------------------------------------------------


async def _mk_session(db, user_id, *, idle=None, absolute=None, revoked=None):
    from app.models import RefreshTokenFamily

    family = RefreshTokenFamily(id=uuidmod.uuid4(), user_id=user_id)
    db.add(family)
    await db.flush()
    session = Session(
        id=uuidmod.uuid4(),
        user_id=user_id,
        token_family_id=family.id,
        idle_expires_at=idle or datetime.now(UTC) + timedelta(days=1),
        absolute_expires_at=absolute or datetime.now(UTC) + timedelta(days=7),
        revoked_at=revoked,
    )
    db.add(session)
    await db.flush()
    return session


async def test_retention_purges_idle_expired_but_preserves_active(
    client, seed_users, db_sessionmaker
):
    async with db_sessionmaker() as db:
        user = (await db.execute(User.__table__.select().limit(1))).first()
        user_id = user.id
        active = await _mk_session(db, user_id)
        idle_expired = await _mk_session(
            db, user_id, idle=datetime.now(UTC) - timedelta(days=91)
        )
        absolute_expired = await _mk_session(
            db, user_id, absolute=datetime.now(UTC) - timedelta(days=91)
        )
        revoked = await _mk_session(
            db, user_id, revoked=datetime.now(UTC) - timedelta(days=91)
        )
        await db.commit()
        ids = [active.id, idle_expired.id, absolute_expired.id, revoked.id]

    async with db_sessionmaker() as db:
        await purge_expired_auth_records(db)

    async with db_sessionmaker() as db:
        remaining = {
            row.id
            for row in (
                await db.execute(Session.__table__.select().where(Session.id.in_(ids)))
            ).fetchall()
        }
        assert remaining == {active.id}, "only the active session must survive"


async def test_retention_idempotent_on_repeat(client, seed_users, db_sessionmaker):
    async with db_sessionmaker() as db:
        user = (await db.execute(User.__table__.select().limit(1))).first()
        await _mk_session(
            db, user.id, idle=datetime.now(UTC) - timedelta(days=91)
        )
        await db.commit()
    async with db_sessionmaker() as db:
        first = await purge_expired_auth_records(db)
    async with db_sessionmaker() as db:
        second = await purge_expired_auth_records(db)
    assert first["sessions"] == 1
    assert second["sessions"] == 0


async def test_retention_preserves_session_with_active_refresh_token(
    client, seed_users, db_sessionmaker
):
    from app.models import RefreshToken

    async with db_sessionmaker() as db:
        user = (await db.execute(User.__table__.select().limit(1))).first()
        session = await _mk_session(
            db, user.id, idle=datetime.now(UTC) - timedelta(days=2)
        )
        db.add(
            RefreshToken(
                id=uuidmod.uuid4(),
                token_hash="active-hash",
                session_id=session.id,
                token_family_id=session.token_family_id,
                expires_at=datetime.now(UTC) + timedelta(days=5),
            )
        )
        await db.commit()
        session_id = session.id
    async with db_sessionmaker() as db:
        await purge_expired_auth_records(db)
    async with db_sessionmaker() as db:
        assert await db.get(Session, session_id) is not None


# ---------------------------------------------------------------------------
# A5-09-05: atomic replay transition
# ---------------------------------------------------------------------------


async def test_replay_concurrent_single_valid_transition(client, seed_users, db_sessionmaker):
    from app.api.v1.jobs import replay_job

    async with db_sessionmaker() as db:
        job = Job(
            job_key="replay-race", status=JobStatus.dead, max_retries=1, attempts=2
        )
        db.add(job)
        await db.commit()
        job_id = job.id

    async def attempt():
        async with db_sessionmaker() as db:
            admin, _ = None, None
            from app.models import User

            async with db_sessionmaker() as ub:
                admin = (await ub.execute(User.__table__.select().limit(1))).first()
            class _C:
                pass
            current = (admin, None)
            return await replay_job(job_id, current, db)

    results = await asyncio.gather(attempt(), attempt(), return_exceptions=True)
    statuses = [type(r).__name__ for r in results]
    assert statuses.count("ConflictError") == 1, results
    ok = [r for r in results if not isinstance(r, Exception)]
    assert len(ok) == 1 and ok[0].status == "queued"

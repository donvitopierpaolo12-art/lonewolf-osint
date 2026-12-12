"""M2.0 OSINT connector tests: SSRF/egress guard, provider contract,
credentials BLOCKED behavior, mock-provider execution through the real
collection pipeline, deduplication and provenance persistence."""

import uuid as uuidmod

import httpx
import pytest
from httpx import AsyncClient

from app.osint import github, google
from app.osint.contract import ConnectorError
from app.osint.ssrf import validate_url
from app.services.collections import execute_collection

H = lambda tokens: {"Authorization": f"Bearer {tokens['access_token']}"}  # noqa: E731


async def _mk_investigation(client: AsyncClient, tokens: dict, title: str) -> dict:
    response = await client.post("/api/v1/investigations", json={"title": title}, headers=H(tokens))
    assert response.status_code == 201, response.text
    return response.json()


def test_ssrf_rejects_non_allowlisted_host():
    with pytest.raises(ConnectorError) as exc:
        validate_url("https://evil.example.com/x", ("api.github.com",))
    assert exc.value.kind == "FORBIDDEN"


def test_ssrf_rejects_non_https():
    with pytest.raises(ConnectorError) as exc:
        validate_url("http://api.github.com/users/octocat", ("api.github.com",))
    assert exc.value.kind == "PROVIDER_ERROR"


def test_ssrf_rejects_private_resolution(monkeypatch):
    import socket

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))],
    )
    with pytest.raises(ConnectorError) as exc:
        validate_url("https://api.github.com/users/octocat", ("api.github.com",))
    assert exc.value.kind == "FORBIDDEN"


def test_ssrf_allows_allowlisted_public_host(monkeypatch):
    import socket

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("140.82.121.6", 443))],
    )
    validate_url("https://api.github.com/users/octocat", ("api.github.com",))


async def test_google_blocked_without_credentials():
    with pytest.raises(ConnectorError) as exc:
        await google.search("test query")
    assert exc.value.kind == "BLOCKED"


async def test_github_fetch_user_mock():
    payload = {
        "id": 583231,
        "login": "octocat",
        "name": "The Octocat",
        "html_url": "https://github.com/octocat",
        "public_repos": 8,
    }
    transport = httpx.MockTransport(lambda req: httpx.Response(200, json=payload))
    async with httpx.AsyncClient(transport=transport) as client:
        result = await github.fetch_user("octocat", client=client)
    assert result.normalized[0]["gid"] == 583231
    assert result.provenance.provider == "github"
    assert result.provenance.method == "github.rest.users.get"
    assert "github_user_id" in result.provenance.provider_ids


async def test_github_rate_limit_classified_as_quota():
    transport = httpx.MockTransport(lambda req: httpx.Response(429, json={}))
    async with httpx.AsyncClient(transport=transport) as client:
        with pytest.raises(ConnectorError) as exc:
            await github.fetch_user("octocat", client=client)
    assert exc.value.kind == "QUOTA"


async def test_github_auth_failure_classified_as_forbidden():
    transport = httpx.MockTransport(lambda req: httpx.Response(403, json={}))
    async with httpx.AsyncClient(transport=transport) as client:
        with pytest.raises(ConnectorError) as exc:
            await github.fetch_user("octocat", client=client)
    assert exc.value.kind == "FORBIDDEN"


async def test_github_invalid_login_rejected():
    with pytest.raises(ConnectorError) as exc:
        await github.fetch_user("../etc/passwd")
    assert exc.value.kind == "INVALID_INPUT"


async def test_collection_pipeline_persists_evidence_with_provenance(
    client, seed_users, db_sessionmaker
):
    tokens = await _login_analyst(client)
    inv = await _mk_investigation(client, tokens, "Collection investigation")

    from app.models import Collection as CollectionModel

    async with db_sessionmaker() as db:
        collection = CollectionModel(
            investigation_id=uuidmod.UUID(inv["id"]),
            connector_id="github-public",
            provider="github",
            capability="user.profile",
            input_json={
                "login": "octocat",
                "_mock_responses": [
                    {
                        "status": 200,
                        "json": {
                            "id": 583231,
                            "login": "octocat",
                            "html_url": "https://github.com/octocat",
                        },
                    }
                ],
            },
        )
        db.add(collection)
        await db.commit()
        collection_id = str(collection.id)

    response = await client.get(
        f"/api/v1/investigations/{inv['id']}/collections", headers=H(tokens)
    )
    assert response.status_code == 200

    count = await execute_collection(
        {"db_sessionmaker": db_sessionmaker}, __import__("uuid").UUID(collection_id)
    )
    assert count == 1

    evidence = await client.get(
        f"/api/v1/investigations/{inv['id']}/collections/{collection_id}/evidence",
        headers=H(tokens),
    )
    assert evidence.status_code == 200
    rows = evidence.json()
    assert len(rows) == 1
    row = rows[0]
    assert row["provider"] == "github"
    assert row["method"] == "github.rest.users.get"
    assert row["source_url"].startswith("https://api.github.com/users/octocat")
    assert row["query_ref"] == "login=octocat"

    rerun = await execute_collection(
        {"db_sessionmaker": db_sessionmaker}, __import__("uuid").UUID(collection_id)
    )
    assert rerun == 0


async def test_collection_google_blocked_marks_collection_failed(
    client, seed_users, db_sessionmaker
):
    tokens = await _login_analyst(client)
    inv = await _mk_investigation(client, tokens, "Google blocked")
    from app.models import Collection as CollectionModel

    async with db_sessionmaker() as db:
        collection = CollectionModel(
            investigation_id=uuidmod.UUID(inv["id"]),
            connector_id="google-search",
            provider="google",
            capability="search.web",
            input_json={"query": "test", "_mock_responses": [{"status": 200, "json": {}}]},
        )
        db.add(collection)
        await db.commit()
        collection_id = str(collection.id)
    await execute_collection(
        {"db_sessionmaker": db_sessionmaker}, __import__("uuid").UUID(collection_id)
    )
    listing = await client.get(f"/api/v1/investigations/{inv['id']}/collections", headers=H(tokens))
    rows = {c["id"]: c for c in listing.json()}
    assert rows[collection_id]["status"] == "failed"
    assert rows[collection_id]["error_kind"] == "BLOCKED"


async def test_collection_viewer_forbidden(client, seed_users):
    from tests.conftest import login

    analyst = await login(client, "analyst@example.org", "AnalystPassw0rd!")
    viewer = await login(client, "viewer@example.org", "ViewerPassw0rd!")
    inv = await _mk_investigation(client, analyst, "Viewer isolation")
    payload = {
        "connector_id": "github-public",
        "capability": "user.profile",
        "input": {"login": "octocat"},
    }
    response = await client.post(
        f"/api/v1/investigations/{inv['id']}/collections", json=payload, headers=H(viewer)
    )
    assert response.status_code == 403


async def _login_analyst(client: AsyncClient) -> dict:
    from tests.conftest import login

    return await login(client, "analyst@example.org", "AnalystPassw0rd!")

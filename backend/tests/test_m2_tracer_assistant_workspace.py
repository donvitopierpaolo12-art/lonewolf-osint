"""M2.1/M2.2/M2.3 tests: TRACER entities/relationships/provenance/authorization,
AI assistant (mock provider, citation validation), investigation workspace
(notes, attachments, export)."""

import uuid as uuidmod

from httpx import AsyncClient

from app.models import (
    Collection,
    CollectionStatus,
    Evidence,
)

H = lambda tokens: {"Authorization": f"Bearer {tokens['access_token']}"}  # noqa: E731


async def _login(client: AsyncClient, email: str, password: str) -> dict:
    from tests.conftest import login

    return await login(client, email, password)


async def _mk_investigation(client: AsyncClient, tokens: dict, title: str) -> dict:
    response = await client.post("/api/v1/investigations", json={"title": title}, headers=H(tokens))
    assert response.status_code == 201, response.text
    return response.json()


async def _mk_evidence(db_sessionmaker, inv_id: str) -> str:
    async with db_sessionmaker() as db:
        collection = Collection(
            investigation_id=uuidmod.UUID(inv_id),
            connector_id="github-public",
            provider="github",
            capability="user.profile",
            input_json={},
            status=CollectionStatus.completed,
        )
        db.add(collection)
        await db.flush()
        evidence = Evidence(
            collection_id=collection.id,
            investigation_id=uuidmod.UUID(inv_id),
            provider="github",
            connector_id="github-public",
            source_url="https://api.github.com/users/octocat",
            method="github.rest.users.get",
            query_ref="login=octocat",
            retrieved_at=collection.created_at,
            content={"login": "octocat"},
            dedup_hash=uuidmod.uuid4().hex,
        )
        db.add(evidence)
        await db.commit()
        return str(evidence.id)


async def _entity(client: AsyncClient, tokens: dict, inv_id: str, type_: str, value: str) -> dict:
    response = await client.post(
        f"/api/v1/investigations/{inv_id}/tracer/entities",
        json={"type": type_, "value": value},
        headers=H(tokens),
    )
    assert response.status_code == 201, response.text
    return response.json()


async def test_tracer_entity_upsert_deduplicates(client, seed_users):
    tokens = await _login(client, "analyst@example.org", "AnalystPassw0rd!")
    inv = await _mk_investigation(client, tokens, "Tracer dedup")
    first = await _entity(client, tokens, inv["id"], "domain", "Example.COM.")
    again = await _entity(client, tokens, inv["id"], "domain", "example.com")
    assert first["id"] == again["id"]
    listing = await client.get(
        f"/api/v1/investigations/{inv['id']}/tracer/entities", headers=H(tokens)
    )
    assert len(listing.json()) == 1
    assert listing.json()[0]["key"]["canonical"] == "example.com"


async def test_tracer_edge_requires_valid_evidence(client, seed_users, db_sessionmaker):
    tokens = await _login(client, "analyst@example.org", "AnalystPassw0rd!")
    inv = await _mk_investigation(client, tokens, "Tracer evidence")
    src = await _entity(client, tokens, inv["id"], "domain", "example.org")
    tgt = await _entity(client, tokens, inv["id"], "ip", "93.184.216.34")

    missing = await client.post(
        f"/api/v1/investigations/{inv['id']}/tracer/relationships",
        json={
            "source_type": "domain",
            "source_value": "example.org",
            "target_type": "ip",
            "target_value": "93.184.216.34",
            "relation": "resolves_to",
            "evidence_id": str(uuidmod.uuid4()),
            "method": "observed",
        },
        headers=H(tokens),
    )
    assert missing.status_code == 400

    evidence_id = await _mk_evidence(db_sessionmaker, inv["id"])
    ok = await client.post(
        f"/api/v1/investigations/{inv['id']}/tracer/relationships",
        json={
            "source_type": "domain",
            "source_value": "example.org",
            "target_type": "ip",
            "target_value": "93.184.216.34",
            "relation": "resolves_to",
            "evidence_id": evidence_id,
            "method": "observed",
        },
        headers=H(tokens),
    )
    assert ok.status_code == 201, ok.text
    edge = ok.json()
    assert edge["confidence"] == 1.0
    assert edge["verification"] == "unverified"

    duplicate = await client.post(
        f"/api/v1/investigations/{inv['id']}/tracer/relationships",
        json={
            "source_type": "domain",
            "source_value": "example.org",
            "target_type": "ip",
            "target_value": "93.184.216.34",
            "relation": "resolves_to",
            "evidence_id": evidence_id,
            "method": "observed",
        },
        headers=H(tokens),
    )
    assert duplicate.status_code in (200, 201, 409)
    assert src and tgt


async def test_tracer_edge_rejects_cross_investigation_evidence(
    client, seed_users, db_sessionmaker
):
    tokens = await _login(client, "analyst@example.org", "AnalystPassw0rd!")
    inv_a = await _mk_investigation(client, tokens, "Tracer A")
    inv_b = await _mk_investigation(client, tokens, "Tracer B")
    foreign_evidence = await _mk_evidence(db_sessionmaker, inv_a["id"])
    await _entity(client, tokens, inv_b["id"], "domain", "example.net")
    response = await client.post(
        f"/api/v1/investigations/{inv_b['id']}/tracer/relationships",
        json={
            "source_type": "domain",
            "source_value": "example.net",
            "target_type": "ip",
            "target_value": "93.184.216.34",
            "relation": "resolves_to",
            "evidence_id": foreign_evidence,
            "method": "correlated",
        },
        headers=H(tokens),
    )
    assert response.status_code == 400


async def test_tracer_traverse_is_investigation_scoped(client, seed_users, db_sessionmaker):
    tokens = await _login(client, "analyst@example.org", "AnalystPassw0rd!")
    inv = await _mk_investigation(client, tokens, "Tracer traversal")
    evidence_id = await _mk_evidence(db_sessionmaker, inv["id"])
    a = await _entity(client, tokens, inv["id"], "domain", "a.example")
    b = await _entity(client, tokens, inv["id"], "ip", "10.0.0.1")
    edge = await client.post(
        f"/api/v1/investigations/{inv['id']}/tracer/relationships",
        json={
            "source_type": "domain",
            "source_value": "a.example",
            "target_type": "ip",
            "target_value": "10.0.0.1",
            "relation": "resolves_to",
            "evidence_id": evidence_id,
            "method": "observed",
        },
        headers=H(tokens),
    )
    assert edge.status_code == 201

    graph = await client.get(
        f"/api/v1/investigations/{inv['id']}/tracer/graph?start={a['id']}&depth=3",
        headers=H(tokens),
    )
    assert graph.status_code == 200
    body = graph.json()
    node_ids = {n["id"] for n in body["nodes"]}
    assert {a["id"], b["id"]} <= node_ids
    assert any(e["evidence_id"] == evidence_id for e in body["edges"])


async def test_tracer_verify_updates_status(client, seed_users, db_sessionmaker):
    tokens = await _login(client, "analyst@example.org", "AnalystPassw0rd!")
    inv = await _mk_investigation(client, tokens, "Tracer verify")
    evidence_id = await _mk_evidence(db_sessionmaker, inv["id"])
    edge = await client.post(
        f"/api/v1/investigations/{inv['id']}/tracer/relationships",
        json={
            "source_type": "domain",
            "source_value": "verify.example",
            "target_type": "ip",
            "target_value": "192.0.2.1",
            "relation": "resolves_to",
            "evidence_id": evidence_id,
            "method": "correlated",
        },
        headers=H(tokens),
    )
    edge_id = edge.json()["id"]
    verified = await client.post(
        f"/api/v1/investigations/{inv['id']}/tracer/relationships/{edge_id}/verify",
        json={"verification": "verified"},
        headers=H(tokens),
    )
    assert verified.status_code == 200
    assert verified.json()["verification"] == "verified"


async def test_assistant_mock_summary_with_citations(client, seed_users, db_sessionmaker):
    tokens = await _login(client, "analyst@example.org", "AnalystPassw0rd!")
    inv = await _mk_investigation(client, tokens, "Assistant summary")
    evidence_id = await _mk_evidence(db_sessionmaker, inv["id"])
    await client.post(
        f"/api/v1/investigations/{inv['id']}/tracer/relationships",
        json={
            "source_type": "domain",
            "source_value": "ai.example",
            "target_type": "ip",
            "target_value": "198.51.100.7",
            "relation": "resolves_to",
            "evidence_id": evidence_id,
            "method": "observed",
        },
        headers=H(tokens),
    )
    response = await client.post(
        f"/api/v1/investigations/{inv['id']}/assistant",
        json={"task": "summarize"},
        headers=H(tokens),
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["provider"] == "mock"
    assert body["kind"] == "fact_summary"
    assert "FACT (source-reported)" in body["text"]
    assert evidence_id in body["citations"]
    assert body["invalid_citations"] == []


async def test_assistant_status_reports_blocked_live_integration(client, seed_users):
    tokens = await _login(client, "analyst@example.org", "AnalystPassw0rd!")
    inv = await _mk_investigation(client, tokens, "Assistant status")
    response = await client.get(
        f"/api/v1/investigations/{inv['id']}/assistant/status", headers=H(tokens)
    )
    assert response.status_code == 200
    body = response.json()
    assert body["live_integration"] == "BLOCKED" or body["provider"] == "mock"


async def test_assistant_forbidden_for_viewer(client, seed_users):
    analyst = await _login(client, "analyst@example.org", "AnalystPassw0rd!")
    viewer = await _login(client, "viewer@example.org", "ViewerPassw0rd!")
    inv = await _mk_investigation(client, analyst, "Assistant isolation")
    response = await client.post(
        f"/api/v1/investigations/{inv['id']}/assistant",
        json={"task": "summarize"},
        headers=H(viewer),
    )
    assert response.status_code == 403


async def test_workspace_notes_and_attachments(client, seed_users):
    tokens = await _login(client, "analyst@example.org", "AnalystPassw0rd!")
    inv = await _mk_investigation(client, tokens, "Workspace flow")

    note = await client.post(
        f"/api/v1/investigations/{inv['id']}/workspace/notes",
        json={"body": "First analyst note"},
        headers=H(tokens),
    )
    assert note.status_code == 201
    notes = await client.get(
        f"/api/v1/investigations/{inv['id']}/workspace/notes", headers=H(tokens)
    )
    assert [n["body"] for n in notes.json()] == ["First analyst note"]

    upload = await client.post(
        f"/api/v1/investigations/{inv['id']}/workspace/attachments",
        files={"file": ("report.txt", b"evidence payload", "text/plain")},
        headers=H(tokens),
    )
    assert upload.status_code == 201, upload.text
    attachment = upload.json()
    assert attachment["mime"] == "text/plain"

    rejected = await client.post(
        f"/api/v1/investigations/{inv['id']}/workspace/attachments",
        files={"file": ("evil.exe", b"MZ...", "application/x-msdownload")},
        headers=H(tokens),
    )
    assert rejected.status_code == 400

    download = await client.get(
        f"/api/v1/investigations/{inv['id']}/workspace/attachments/{attachment['id']}/download",
        headers=H(tokens),
    )
    assert download.status_code == 200
    assert download.content == b"evidence payload"
    assert download.headers["content-type"].startswith("text/plain")
    assert download.headers["x-content-type-options"] == "nosniff"


async def test_workspace_export_is_investigation_scoped(client, seed_users):
    analyst = await _login(client, "analyst@example.org", "AnalystPassw0rd!")
    viewer = await _login(client, "viewer@example.org", "ViewerPassw0rd!")
    inv = await _mk_investigation(client, analyst, "Workspace export")

    export = await client.get(
        f"/api/v1/investigations/{inv['id']}/workspace/export", headers=H(analyst)
    )
    assert export.status_code == 200
    body = export.json()
    assert body["investigation"]["id"] == inv["id"]

    denied = await client.get(
        f"/api/v1/investigations/{inv['id']}/workspace/export", headers=H(viewer)
    )
    assert denied.status_code == 403

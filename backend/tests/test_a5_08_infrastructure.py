"""A5-08 infrastructure hardening tests: pagination + jobs dead-letter."""

import uuid

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.models import Job, JobStatus
from tests.conftest import login


async def _mk_investigation(client: AsyncClient, tokens: dict, title: str) -> dict:
    response = await client.post(
        "/api/v1/investigations",
        json={"title": title},
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert response.status_code == 201, response.text
    return response.json()


async def test_pagination_empty_and_first_page(client, seed_users):
    analyst_tokens = await login(client, "analyst@example.org", "AnalystPassw0rd!")
    response = await client.get(
        "/api/v1/investigations",
        headers={"Authorization": f"Bearer {analyst_tokens['access_token']}"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["items"] == [] and body["next_cursor"] is None

    created = [
        await _mk_investigation(client, analyst_tokens, f"Investigation {i:03d}") for i in range(3)
    ]
    response = await client.get(
        "/api/v1/investigations?limit=2",
        headers={"Authorization": f"Bearer {analyst_tokens['access_token']}"},
    )
    body = response.json()
    assert len(body["items"]) == 2
    assert body["next_cursor"] is not None
    first_ids = {item["id"] for item in body["items"]}
    assert first_ids == {created[2]["id"], created[1]["id"]}


async def test_pagination_subsequent_pages_and_stable_order(client, seed_users):
    analyst_tokens = await login(client, "analyst@example.org", "AnalystPassw0rd!")
    created = [await _mk_investigation(client, analyst_tokens, f"Race {i:03d}") for i in range(5)]
    seen: list[str] = []
    cursor = ""
    for _ in range(10):
        url = "/api/v1/investigations?limit=2" + (f"&cursor={cursor}" if cursor else "")
        response = await client.get(
            url, headers={"Authorization": f"Bearer {analyst_tokens['access_token']}"}
        )
        assert response.status_code == 200
        body = response.json()
        seen.extend(item["id"] for item in body["items"])
        cursor = body["next_cursor"] or ""
        if not cursor:
            break
    assert seen == [inv["id"] for inv in reversed(created)]


async def test_pagination_invalid_cursor_rejected(client, seed_users):
    analyst_tokens = await login(client, "analyst@example.org", "AnalystPassw0rd!")
    response = await client.get(
        "/api/v1/investigations?cursor=%%%not-a-cursor",
        headers={"Authorization": f"Bearer {analyst_tokens['access_token']}"},
    )
    assert response.status_code == 400


async def test_pagination_limit_capped(client, seed_users):
    analyst_tokens = await login(client, "analyst@example.org", "AnalystPassw0rd!")
    response = await client.get(
        "/api/v1/investigations?limit=500",
        headers={"Authorization": f"Bearer {analyst_tokens['access_token']}"},
    )
    assert response.status_code == 422


async def test_pagination_membership_isolation(client, seed_users):
    analyst_tokens = await login(client, "analyst@example.org", "AnalystPassw0rd!")
    viewer_tokens = await login(client, "viewer@example.org", "ViewerPassw0rd!")
    inv = await _mk_investigation(client, analyst_tokens, "Analyst-only investigation")
    response = await client.get(
        "/api/v1/investigations",
        headers={"Authorization": f"Bearer {viewer_tokens['access_token']}"},
    )
    ids = {item["id"] for item in response.json()["items"]}
    assert inv["id"] not in ids
    admin_tokens = await login(client, "admin@example.org", "AdminPassw0rd!")
    response = await client.get(
        "/api/v1/investigations?limit=100",
        headers={"Authorization": f"Bearer {admin_tokens['access_token']}"},
    )
    ids = {item["id"] for item in response.json()["items"]}
    assert inv["id"] in ids


async def _seed_job(db_sessionmaker, *, status: JobStatus, attempts: int = 0) -> uuid.UUID:
    async with db_sessionmaker() as db:
        job = Job(job_key=f"test:{uuid.uuid4()}", status=status, attempts=attempts, max_retries=2)
        db.add(job)
        await db.commit()
        return job.id


async def test_job_stats_admin_only(client, seed_users):
    viewer_tokens = await login(client, "viewer@example.org", "ViewerPassw0rd!")
    response = await client.get(
        "/api/v1/jobs/stats", headers={"Authorization": f"Bearer {viewer_tokens['access_token']}"}
    )
    assert response.status_code == 403
    admin_tokens = await login(client, "admin@example.org", "AdminPassw0rd!")
    response = await client.get(
        "/api/v1/jobs/stats", headers={"Authorization": f"Bearer {admin_tokens['access_token']}"}
    )
    assert response.status_code == 200
    assert "dead" in response.json()


async def test_replay_terminal_job_only(client, seed_users, db_sessionmaker: async_sessionmaker):
    admin_tokens = await login(client, "admin@example.org", "AdminPassw0rd!")
    headers = {"Authorization": f"Bearer {admin_tokens['access_token']}"}
    dead_id = await _seed_job(db_sessionmaker, status=JobStatus.dead, attempts=3)
    done_id = await _seed_job(db_sessionmaker, status=JobStatus.done)

    ok = await client.post(f"/api/v1/jobs/{dead_id}/replay", headers=headers)
    assert ok.status_code == 200, ok.text
    assert ok.json()["status"] == "queued"
    assert ok.json()["attempts"] == 3

    rejected = await client.post(f"/api/v1/jobs/{done_id}/replay", headers=headers)
    assert rejected.status_code == 409

    async with db_sessionmaker() as db:
        job = await db.get(Job, dead_id)
        assert job is not None
        assert job.status == JobStatus.queued
        assert job.error is None and job.lease_token is None


async def test_job_list_filter_by_status(client, seed_users, db_sessionmaker):
    admin_tokens = await login(client, "admin@example.org", "AdminPassw0rd!")
    await _seed_job(db_sessionmaker, status=JobStatus.dead, attempts=3)
    response = await client.get(
        "/api/v1/jobs?status=dead",
        headers={"Authorization": f"Bearer {admin_tokens['access_token']}"},
    )
    assert response.status_code == 200
    items = response.json()["items"]
    assert items and all(item["status"] == "dead" for item in items)

"""M2.0 collection service: enqueue + execute collections with evidence
persistence, deduplication and full provenance. Execution happens on the
worker (job_key "collection:<id>"); the API only enqueues.
"""

from __future__ import annotations

import uuid
from typing import Any

import httpx
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Collection, CollectionStatus, Evidence, Job, JobEffect, JobStatus
from app.osint import github, google
from app.osint.contract import ConnectorError

_MAX_RECORDS = 100


async def enqueue_collection(db: AsyncSession, collection: Collection) -> bool:
    """Create the bookkeeping job and enqueue to ARQ (dedup by job id)."""
    job = Job(
        job_key=f"collection:{collection.id}",
        status=JobStatus.queued,
        effect=JobEffect.idempotent,
        max_retries=3,
    )
    db.add(job)
    await db.flush()
    from app.workers.worker import enqueue_job_id

    delivered = await enqueue_job_id({}, str(job.id))
    await db.commit()
    return delivered is not None


async def execute_collection(ctx: dict, collection_id: uuid.UUID) -> int:
    """Worker handler: run the connector and persist evidence rows.

    Idempotent: re-running an already-completed collection is a no-op and
    dedup_hash makes evidence insertion safe to retry.
    """
    from app.db.session import get_sessionmaker

    maker = ctx.get("db_sessionmaker") or get_sessionmaker()
    async with maker() as db:
        result = await db.execute(select(Collection).where(Collection.id == collection_id))
        collection = result.scalar_one_or_none()
        if collection is None or collection.status in (
            CollectionStatus.completed,
            CollectionStatus.running,
        ):
            return 0
        await db.execute(
            update(Collection)
            .where(Collection.id == collection_id, Collection.status == CollectionStatus.queued)
            .values(status=CollectionStatus.running)
        )
        await db.commit()
        try:
            count = await _run_connector(db, collection)
        except ConnectorError as exc:
            await db.execute(
                update(Collection)
                .where(Collection.id == collection_id)
                .values(
                    status=CollectionStatus.failed,
                    error_kind=exc.kind,
                    error=str(exc)[:500],
                    finished_at=None,
                )
            )
            await db.commit()
            return 0
        await db.execute(
            update(Collection)
            .where(Collection.id == collection_id)
            .values(status=CollectionStatus.completed, result_count=count)
        )
        await db.commit()
        return count


async def _run_connector(db: AsyncSession, collection: Collection) -> int:
    from app.api.v1.collections import _CONNECTORS
    from app.core.config import get_settings

    meta = _CONNECTORS.get(collection.connector_id)
    if meta is None or meta["provider"] != collection.provider:
        raise ConnectorError(
            "INVALID_INPUT", "Collection connector/provider identity mismatch"
        )
    input_data: dict[str, Any] = dict(collection.input_json)
    transport: httpx.AsyncBaseTransport | None = None
    if input_data.get("_mock_responses") is not None:
        if get_settings().environment == "production":
            raise ConnectorError(
                "INVALID_INPUT", "Mock transports are unavailable in production"
            )
        responses: list[httpx.Response] = [
            httpx.Response(int(r["status"]), json=r.get("json", {}))
            for r in input_data["_mock_responses"]
        ]
        transport = httpx.MockTransport(lambda request: responses.pop(0))
    client = httpx.AsyncClient(transport=transport) if transport else None
    try:
        if collection.connector_id == "google-search":
            res = await google.search(
                input_data.get("query", ""),
                start=int(input_data.get("start", 1)),
                num=int(input_data.get("num", 10)),
                client=client,
            )
        elif collection.connector_id == "github-public":
            cap = collection.capability
            if cap == "user.profile":
                res = await github.fetch_user(input_data.get("login", ""), client=client)
            elif cap == "user.repos":
                res = await github.fetch_user_repos(
                    input_data.get("login", ""),
                    page=int(input_data.get("page", 1)),
                    per_page=int(input_data.get("per_page", 30)),
                    client=client,
                )
            elif cap == "repo.commits":
                res = await github.fetch_repo_commits(
                    input_data.get("repo", ""),
                    page=int(input_data.get("page", 1)),
                    per_page=int(input_data.get("per_page", 30)),
                    client=client,
                )
            else:
                raise ConnectorError("INVALID_INPUT", f"Unsupported capability {cap}")
        else:
            raise ConnectorError("INVALID_INPUT", f"Unknown connector {collection.connector_id}")
    finally:
        if client is not None:
            await client.aclose()

    persisted = 0
    for record in res.normalized[:_MAX_RECORDS]:
        evidence = Evidence(
            collection_id=collection.id,
            investigation_id=collection.investigation_id,
            provider=res.provenance.provider,
            connector_id=res.provenance.connector_id,
            source_url=record.get("url") or res.provenance.source_url,
            method=res.provenance.method,
            query_ref=res.provenance.query_ref,
            retrieved_at=res.provenance.retrieved_at,
            data_class=res.provenance.data_class,
            content=record,
            dedup_hash=github.dedup_hash(record)
            if collection.provider == "github"
            else google.dedup_hash(record),
        )
        db.add(evidence)
        persisted += 1
    await db.flush()
    return persisted

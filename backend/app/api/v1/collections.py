"""M2.0 collections API — investigation-scoped, RBAC-enforced."""

import uuid
from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from app.auth.dependencies import AnalystUser, DbSession, require_investigation_access
from app.core.errors import AppError
from app.models import Collection, Evidence
from app.services.audit import record_audit
from app.services.collections import enqueue_collection

router = APIRouter(prefix="/investigations/{investigation_id}/collections", tags=["collections"])

_CONNECTORS: dict[str, dict[str, Any]] = {
    "google-search": {
        "provider": "google",
        "capabilities": ("search.web",),
        "input": {"query": "str(1..512)", "start": "int>=1", "num": "int 1..10"},
    },
    "github-public": {
        "provider": "github",
        "capabilities": ("user.profile", "user.repos", "repo.commits"),
        "input": {"login": "str", "repo": "owner/name", "page": "int>=1", "per_page": "int 1..100"},
    },
}


class CollectionCreateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    connector_id: str = Field(min_length=1, max_length=64)
    capability: str = Field(min_length=1, max_length=64)
    input: dict[str, Any] = Field(default_factory=dict)


class CollectionOut(BaseModel):
    id: str
    investigation_id: str
    connector_id: str
    provider: str
    capability: str
    status: str
    error_kind: str | None
    error: str | None
    result_count: int


class EvidenceOut(BaseModel):
    id: str
    collection_id: str
    provider: str
    source_url: str
    method: str
    query_ref: str
    retrieved_at: str
    data_class: str
    content: dict[str, Any]


def _out(c: Collection) -> CollectionOut:
    return CollectionOut(
        id=str(c.id),
        investigation_id=str(c.investigation_id),
        connector_id=c.connector_id,
        provider=c.provider,
        capability=c.capability,
        status=c.status.value,
        error_kind=c.error_kind,
        error=c.error,
        result_count=c.result_count,
    )


@router.get("/connectors")
async def list_connectors(_current: AnalystUser) -> dict[str, Any]:
    return {"connectors": _CONNECTORS}


@router.post("", response_model=CollectionOut, status_code=201)
async def create_collection(
    investigation_id: uuid.UUID,
    payload: CollectionCreateIn,
    current: AnalystUser,
    db: DbSession,
) -> CollectionOut:
    user, _session = current
    inv = await require_investigation_access(db, current, investigation_id, write=True)
    meta = _CONNECTORS.get(payload.connector_id)
    if meta is None:
        raise AppError("Unknown connector.", status_code=400)
    if payload.capability not in meta["capabilities"]:
        raise AppError("Capability not supported by this connector.", status_code=400)
    reserved = sorted(k for k in payload.input if k.startswith("_"))
    if reserved:
        raise AppError(
            "Reserved input keys are not allowed: " + ", ".join(reserved),
            status_code=400,
        )
    collection = Collection(
        investigation_id=inv.id,
        connector_id=payload.connector_id,
        provider=meta["provider"],
        capability=payload.capability,
        input_json=payload.input,
        requested_by=user.id,
    )
    db.add(collection)
    await db.flush()
    await record_audit(
        db,
        user_id=user.id,
        action="collections.create",
        resource_type="collection",
        resource_id=str(collection.id),
        detail={"connector": payload.connector_id, "capability": payload.capability},
    )
    await enqueue_collection(db, collection)
    refreshed = await db.get(Collection, collection.id)
    assert refreshed is not None
    return _out(refreshed)


@router.get("", response_model=list[CollectionOut])
async def list_collections(
    investigation_id: uuid.UUID, current: AnalystUser, db: DbSession
) -> list[CollectionOut]:
    inv = await require_investigation_access(db, current, investigation_id)
    result = await db.execute(
        select(Collection)
        .where(Collection.investigation_id == inv.id)
        .order_by(Collection.created_at.desc(), Collection.id.desc())
        .limit(100)
    )
    return [_out(c) for c in result.scalars()]


@router.get("/{collection_id}/evidence", response_model=list[EvidenceOut])
async def list_evidence(
    investigation_id: uuid.UUID,
    collection_id: uuid.UUID,
    current: AnalystUser,
    db: DbSession,
) -> list[EvidenceOut]:
    inv = await require_investigation_access(db, current, investigation_id)
    result = await db.execute(
        select(Evidence)
        .where(
            Evidence.investigation_id == inv.id,
            Evidence.collection_id == collection_id,
        )
        .order_by(Evidence.retrieved_at.desc(), Evidence.id.desc())
        .limit(200)
    )
    return [
        EvidenceOut(
            id=str(e.id),
            collection_id=str(e.collection_id),
            provider=e.provider,
            source_url=e.source_url,
            method=e.method,
            query_ref=e.query_ref,
            retrieved_at=e.retrieved_at.isoformat(),
            data_class=e.data_class,
            content=e.content,
        )
        for e in result.scalars()
    ]

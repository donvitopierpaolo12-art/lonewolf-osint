"""M2.1 TRACER API — investigation-scoped entity/relationship operations."""

import uuid
from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from app.auth.dependencies import AnalystUser, DbSession, require_investigation_access
from app.core.errors import AppError
from app.models import (
    CorrelationMethod,
    Entity,
    EntityType,
    RelationType,
    Verification,
)
from app.services.audit import record_audit
from app.services.tracer import (
    create_relationship,
    traverse,
    upsert_entity,
    verify_edge,
)

router = APIRouter(prefix="/investigations/{investigation_id}/tracer", tags=["tracer"])


class EntityIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: str = Field(
        pattern="^(domain|ip|url|github_user|github_repo|org|certificate|infra_record)$"
    )
    value: str = Field(min_length=1, max_length=2000)


class RelationshipIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_type: str
    source_value: str = Field(min_length=1, max_length=2000)
    target_type: str
    target_value: str = Field(min_length=1, max_length=2000)
    relation: str
    evidence_id: str
    method: str = Field(pattern="^(observed|extracted|correlated|inferred)$")


class VerifyIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verification: str = Field(pattern="^(verified|contradicted|unverified)$")


class EntityOut(BaseModel):
    id: str
    type: str
    label: str
    key: dict[str, Any]


class EdgeOut(BaseModel):
    id: str
    source: str
    target: str
    relation: str
    evidence_id: str
    method: str
    confidence: float
    verification: str


@router.post("/entities", response_model=EntityOut, status_code=201)
async def create_entity(
    investigation_id: uuid.UUID, payload: EntityIn, current: AnalystUser, db: DbSession
) -> EntityOut:
    _user, _session = current
    inv = await require_investigation_access(db, current, investigation_id, write=True)
    entity = await upsert_entity(
        db,
        investigation_id=inv.id,
        type_=EntityType(payload.type),
        value=payload.value,
    )
    await record_audit(
        db,
        user_id=current[0].id,
        action="tracer.entity.create",
        resource_type="entity",
        resource_id=str(entity.id),
    )
    await db.commit()
    return EntityOut(id=str(entity.id), type=entity.type.value, label=entity.label, key=entity.key)


@router.get("/entities", response_model=list[EntityOut])
async def list_entities(
    investigation_id: uuid.UUID, current: AnalystUser, db: DbSession, limit: int = 100
) -> list[EntityOut]:
    inv = await require_investigation_access(db, current, investigation_id)
    result = await db.execute(
        select(Entity)
        .where(Entity.investigation_id == inv.id)
        .order_by(Entity.last_seen_at.desc())
        .limit(min(limit, 200))
    )
    return [
        EntityOut(id=str(e.id), type=e.type.value, label=e.label, key=e.key)
        for e in result.scalars()
    ]


@router.post("/relationships", response_model=EdgeOut, status_code=201)
async def create_edge(
    investigation_id: uuid.UUID, payload: RelationshipIn, current: AnalystUser, db: DbSession
) -> EdgeOut:
    inv = await require_investigation_access(db, current, investigation_id, write=True)
    try:
        evidence_id = uuid.UUID(payload.evidence_id)
        relation = RelationType(payload.relation)
        method = CorrelationMethod(payload.method)
        source_type = EntityType(payload.source_type)
        target_type = EntityType(payload.target_type)
    except ValueError as exc:
        raise AppError("Invalid relationship payload.", status_code=400) from exc
    source = await upsert_entity(
        db, investigation_id=inv.id, type_=source_type, value=payload.source_value
    )
    target = await upsert_entity(
        db, investigation_id=inv.id, type_=target_type, value=payload.target_value
    )
    try:
        edge = await create_relationship(
            db,
            investigation_id=inv.id,
            source=source,
            target=target,
            relation=relation,
            evidence_id=evidence_id,
            method=method,
        )
    except AppError:
        await db.rollback()
        raise
    await record_audit(
        db,
        user_id=current[0].id,
        action="tracer.edge.create",
        resource_type="entity_relationship",
        resource_id=str(edge.id),
        detail={"evidence_id": payload.evidence_id},
    )
    await db.commit()
    return EdgeOut(
        id=str(edge.id),
        source=str(edge.source_id),
        target=str(edge.target_id),
        relation=edge.relation.value,
        evidence_id=str(edge.evidence_id),
        method=edge.method.value,
        confidence=float(edge.confidence),
        verification=edge.verification.value,
    )


@router.post("/relationships/{edge_id}/verify", response_model=EdgeOut)
async def verify(
    investigation_id: uuid.UUID,
    edge_id: uuid.UUID,
    payload: VerifyIn,
    current: AnalystUser,
    db: DbSession,
) -> EdgeOut:
    inv = await require_investigation_access(db, current, investigation_id, write=True)
    edge = await verify_edge(
        db,
        investigation_id=inv.id,
        edge_id=edge_id,
        verification=Verification(payload.verification),
    )
    await record_audit(
        db,
        user_id=current[0].id,
        action="tracer.edge.verify",
        resource_type="entity_relationship",
        resource_id=str(edge.id),
        detail={"verification": payload.verification},
    )
    await db.commit()
    return EdgeOut(
        id=str(edge.id),
        source=str(edge.source_id),
        target=str(edge.target_id),
        relation=edge.relation.value,
        evidence_id=str(edge.evidence_id),
        method=edge.method.value,
        confidence=float(edge.confidence),
        verification=edge.verification.value,
    )


@router.get("/graph")
async def graph(
    investigation_id: uuid.UUID,
    current: AnalystUser,
    db: DbSession,
    start: str = "",
    depth: int = 2,
) -> dict[str, Any]:
    inv = await require_investigation_access(db, current, investigation_id)
    try:
        start_id = uuid.UUID(start)
    except ValueError as exc:
        raise AppError("Invalid start entity id.", status_code=400) from exc
    return await traverse(db, investigation_id=inv.id, start_entity=start_id, depth=depth)

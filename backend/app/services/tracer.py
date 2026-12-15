"""M2.1 TRACER service: entity normalization/resolution and evidence-backed
relationship creation with bounded, investigation-scoped graph traversal.
"""

from __future__ import annotations

import hashlib
import ipaddress
import uuid
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import AppError, NotFoundError
from app.models import (
    CorrelationMethod,
    Entity,
    EntityRelationship,
    EntityType,
    Evidence,
    RelationType,
    Verification,
    confidence_for_method,
)

_MAX_DEPTH = 5


def _canonical(type_: EntityType, value: str) -> str:
    v = value.strip()
    if type_ == EntityType.domain:
        v = v.lower().rstrip(".")
        if not v or "/" in v or len(v) > 253:
            raise AppError("Invalid domain.", status_code=400)
        return v
    if type_ == EntityType.ip:
        try:
            return str(ipaddress.ip_address(v))
        except ValueError as exc:
            raise AppError("Invalid IP address.", status_code=400) from exc
    if type_ == EntityType.url:
        parts = urlsplit(v)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise AppError("Invalid URL.", status_code=400)
        return f"{parts.scheme}://{parts.hostname.lower()}{parts.path or ''}".rstrip("/")
    if type_ in (EntityType.github_user, EntityType.org):
        return v.lstrip("@").lower()
    return v


def _key_hash(type_: EntityType, canonical: str) -> str:
    return hashlib.sha256(f"{type_.value}|{canonical}".encode()).hexdigest()


async def upsert_entity(
    db: AsyncSession,
    *,
    investigation_id: uuid.UUID,
    type_: EntityType,
    value: str,
) -> Entity:
    canonical = _canonical(type_, value)
    kh = _key_hash(type_, canonical)
    result = await db.execute(
        select(Entity).where(
            Entity.investigation_id == investigation_id,
            Entity.type == type_,
            Entity.key_hash == kh,
        )
    )
    entity = result.scalar_one_or_none()
    if entity is not None:
        return entity
    entity = Entity(
        investigation_id=investigation_id,
        type=type_,
        key={"canonical": canonical},
        key_hash=kh,
        label=canonical[:255],
    )
    db.add(entity)
    await db.flush()
    return entity


async def create_relationship(
    db: AsyncSession,
    *,
    investigation_id: uuid.UUID,
    source: Entity,
    target: Entity,
    relation: RelationType,
    evidence_id: uuid.UUID,
    method: CorrelationMethod,
) -> EntityRelationship:
    if source.id == target.id:
        raise AppError("Self edges are not allowed.", status_code=400)
    ev = await db.get(Evidence, evidence_id)
    if ev is None or ev.investigation_id != investigation_id:
        raise AppError("Evidence does not belong to this investigation.", status_code=400)
    existing = (
        await db.execute(
            select(EntityRelationship).where(
                EntityRelationship.investigation_id == investigation_id,
                EntityRelationship.source_id == source.id,
                EntityRelationship.target_id == target.id,
                EntityRelationship.relation == relation,
                EntityRelationship.evidence_id == evidence_id,
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        return existing
    edge = EntityRelationship(
        investigation_id=investigation_id,
        source_id=source.id,
        target_id=target.id,
        relation=relation,
        evidence_id=evidence_id,
        method=method,
        confidence=confidence_for_method(method),
        verification=Verification.unverified,
    )
    db.add(edge)
    await db.flush()
    return edge


async def verify_edge(
    db: AsyncSession,
    *,
    investigation_id: uuid.UUID,
    edge_id: uuid.UUID,
    verification: Verification,
) -> EntityRelationship:
    edge = await db.get(EntityRelationship, edge_id)
    if edge is None or edge.investigation_id != investigation_id:
        raise NotFoundError("Relationship not found.")
    edge.verification = verification
    await db.flush()
    return edge


async def traverse(
    db: AsyncSession,
    *,
    investigation_id: uuid.UUID,
    start_entity: uuid.UUID,
    depth: int = 2,
) -> dict[str, Any]:
    """Bounded BFS traversal, investigation-scoped at every level. Depth
    capped at 5 to prevent graph expansion abuse. Returns nodes+edges with
    evidence provenance. Uses portable iterative joins instead of a raw
    recursive CTE so both PostgreSQL and SQLite behave identically."""
    depth = max(1, min(depth, _MAX_DEPTH))
    start = await db.get(Entity, start_entity)
    if start is None or start.investigation_id != investigation_id:
        raise NotFoundError("Entity not found.")

    frontier: list[uuid.UUID] = [start_entity]
    visited: set[uuid.UUID] = {start_entity}
    edge_ids: list[uuid.UUID] = []
    edge_rows: list[EntityRelationship] = []
    current_depth = 0
    while frontier and current_depth < depth:
        rows = (
            (
                await db.execute(
                    select(EntityRelationship)
                    .where(
                        EntityRelationship.source_id.in_(frontier),
                        EntityRelationship.investigation_id == investigation_id,
                    )
                    .limit(500)
                )
            )
            .scalars()
            .all()
        )
        nxt: list[uuid.UUID] = []
        for r in rows:
            if r.id not in edge_ids:
                edge_ids.append(r.id)
                edge_rows.append(r)
            if r.target_id not in visited:
                visited.add(r.target_id)
                nxt.append(r.target_id)
            if len(edge_ids) >= 500:
                break
        frontier = nxt
        current_depth += 1

    node_ids = list(visited)[:500]
    ents = (
        (
            await db.execute(
                select(Entity).where(
                    Entity.id.in_(node_ids),
                    Entity.investigation_id == investigation_id,
                )
            )
        )
        .scalars()
        .all()
    )
    nodes = [{"id": str(e.id), "type": e.type.value, "label": e.label} for e in ents]
    edges = [
        {
            "id": str(r.id),
            "source": str(r.source_id),
            "target": str(r.target_id),
            "relation": r.relation.value,
            "evidence_id": str(r.evidence_id),
            "method": r.method.value,
            "confidence": float(r.confidence),
            "verification": r.verification.value,
            "depth": current_depth,
        }
        for r in edge_rows
    ]
    return {"root": str(start_entity), "depth": depth, "nodes": nodes, "edges": edges}

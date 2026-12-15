import enum
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Numeric,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class EntityType(enum.StrEnum):
    domain = "domain"
    ip = "ip"
    url = "url"
    github_user = "github_user"
    github_repo = "github_repo"
    org = "org"
    certificate = "certificate"
    infra_record = "infra_record"


class RelationType(enum.StrEnum):
    resolves_to = "resolves_to"
    hosts = "hosts"
    owned_by = "owned_by"
    authored = "authored"
    referenced_by = "referenced_by"
    cert_for = "cert_for"
    subdomain_of = "subdomain_of"
    communicates_with = "communicates_with"


class CorrelationMethod(enum.StrEnum):
    observed = "observed"
    extracted = "extracted"
    correlated = "correlated"
    inferred = "inferred"


class Verification(enum.StrEnum):
    unverified = "unverified"
    verified = "verified"
    contradicted = "contradicted"


_METHOD_CONFIDENCE = {
    CorrelationMethod.observed: 1.00,
    CorrelationMethod.extracted: 0.90,
    CorrelationMethod.correlated: 0.70,
    CorrelationMethod.inferred: 0.50,
}


def confidence_for_method(method: CorrelationMethod) -> float:
    return _METHOD_CONFIDENCE[method]


class Entity(Base):
    __tablename__ = "entities"
    __table_args__ = (
        UniqueConstraint("investigation_id", "type", "key_hash", name="uq_entity_key"),
        Index("ix_entities_investigation", "investigation_id", "type"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True
    )
    type: Mapped[EntityType] = mapped_column(
        Enum(EntityType, name="entity_type", native_enum=False)
    )
    key: Mapped[dict[str, Any]] = mapped_column(JSONB)
    key_hash: Mapped[str] = mapped_column(String(64))
    label: Mapped[str] = mapped_column(String(255))
    confidence: Mapped[float] = mapped_column(Numeric(3, 2), default=1.0)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class EntityRelationship(Base):
    """Evidence-backed relationship. evidence_id is NOT NULL by design:
    a relationship without evidence cannot exist (anti-fabrication)."""

    __tablename__ = "entity_relationships"
    __table_args__ = (
        UniqueConstraint("source_id", "target_id", "relation", "evidence_id", name="uq_edge"),
        Index("ix_rel_source", "source_id"),
        Index("ix_rel_target", "target_id"),
        CheckConstraint("source_id <> target_id", name="ck_no_self_edge"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True
    )
    source_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("entities.id", ondelete="CASCADE"))
    target_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("entities.id", ondelete="CASCADE"))
    relation: Mapped[RelationType] = mapped_column(
        Enum(RelationType, name="relation_type", native_enum=False)
    )
    evidence_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("evidence.id", ondelete="CASCADE"))
    method: Mapped[CorrelationMethod] = mapped_column(
        Enum(CorrelationMethod, name="correlation_method", native_enum=False)
    )
    confidence: Mapped[float] = mapped_column(Numeric(3, 2))
    verification: Mapped[Verification] = mapped_column(
        Enum(Verification, name="edge_verification", native_enum=False),
        default=Verification.unverified,
    )
    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    valid_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    valid_to: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

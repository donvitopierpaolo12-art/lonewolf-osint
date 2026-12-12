"""M2.1 TRACER: entities + evidence-backed relationships."""
from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "entities",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("investigation_id", sa.Uuid(), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("type", sa.String(32), nullable=False),
        sa.Column("key", JSONB, nullable=False),
        sa.Column("key_hash", sa.String(64), nullable=False),
        sa.Column("label", sa.String(255), nullable=False),
        sa.Column("confidence", sa.Numeric(3, 2), nullable=False, server_default="1.0"),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("investigation_id", "type", "key_hash", name="uq_entity_key"),
    )
    op.create_index("ix_entities_investigation", "entities", ["investigation_id", "type"])
    op.create_table(
        "entity_relationships",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("investigation_id", sa.Uuid(), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("source_id", sa.Uuid(), sa.ForeignKey("entities.id", ondelete="CASCADE"), nullable=False),
        sa.Column("target_id", sa.Uuid(), sa.ForeignKey("entities.id", ondelete="CASCADE"), nullable=False),
        sa.Column("relation", sa.String(32), nullable=False),
        sa.Column("evidence_id", sa.Uuid(), sa.ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False),
        sa.Column("method", sa.String(16), nullable=False),
        sa.Column("confidence", sa.Numeric(3, 2), nullable=False),
        sa.Column("verification", sa.String(16), nullable=False, server_default="unverified"),
        sa.Column("collected_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("valid_from", sa.DateTime(timezone=True), nullable=True),
        sa.Column("valid_to", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("source_id", "target_id", "relation", "evidence_id", name="uq_edge"),
        sa.CheckConstraint("source_id <> target_id", name="ck_no_self_edge"),
    )
    op.create_index("ix_rel_source", "entity_relationships", ["source_id"])
    op.create_index("ix_rel_target", "entity_relationships", ["target_id"])
    op.create_index("ix_rel_investigation", "entity_relationships", ["investigation_id"])


def downgrade() -> None:
    op.drop_index("ix_rel_investigation", table_name="entity_relationships")
    op.drop_index("ix_rel_target", table_name="entity_relationships")
    op.drop_index("ix_rel_source", table_name="entity_relationships")
    op.drop_table("entity_relationships")
    op.drop_index("ix_entities_investigation", table_name="entities")
    op.drop_table("entities")

"""M2.0: collections + evidence tables (evidence provenance)."""
from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "collections",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("investigation_id", sa.Uuid(), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("connector_id", sa.String(64), nullable=False),
        sa.Column("provider", sa.String(64), nullable=False),
        sa.Column("capability", sa.String(64), nullable=False),
        sa.Column("input_json", JSONB, nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="queued"),
        sa.Column("error_kind", sa.String(32), nullable=True),
        sa.Column("error", sa.String(512), nullable=True),
        sa.Column("result_count", sa.Integer, nullable=False, server_default="0"),
        sa.Column("requested_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_collections_investigation", "collections", ["investigation_id", "created_at"])
    op.create_index("ix_collections_status", "collections", ["status"])
    op.create_table(
        "evidence",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("collection_id", sa.Uuid(), sa.ForeignKey("collections.id", ondelete="CASCADE"), nullable=False),
        sa.Column("investigation_id", sa.Uuid(), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("provider", sa.String(64), nullable=False),
        sa.Column("connector_id", sa.String(64), nullable=False),
        sa.Column("source_url", sa.Text, nullable=False),
        sa.Column("method", sa.String(128), nullable=False),
        sa.Column("query_ref", sa.Text, nullable=False),
        sa.Column("retrieved_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("data_class", sa.String(32), nullable=False, server_default="public"),
        sa.Column("content", JSONB, nullable=False),
        sa.Column("dedup_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("collection_id", "dedup_hash", name="uq_evidence_dedup"),
    )
    op.create_index("ix_evidence_collection_id", "evidence", ["collection_id"])
    op.create_index("ix_evidence_investigation", "evidence", ["investigation_id", "retrieved_at"])


def downgrade() -> None:
    op.drop_index("ix_evidence_investigation", table_name="evidence")
    op.drop_index("ix_evidence_collection_id", table_name="evidence")
    op.drop_table("evidence")
    op.drop_index("ix_collections_status", table_name="collections")
    op.drop_index("ix_collections_investigation", table_name="collections")
    op.drop_table("collections")

"""Auth expiry/retention partial indexes (A5-07 A5-07-01).

Partial indexes only: rows that are already revoked/expired are excluded
from the "active" indexes and rows still active are excluded from the
"revoked" indexes, so each index stays small, selective and cheap to
maintain on insert. Reversible via drop_index (no data loss, no constraint
change).
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_index(
        "ix_refresh_tokens_expiry_active",
        "refresh_tokens",
        ["expires_at"],
        postgresql_where=sa.text("revoked_at IS NULL"),
    )
    op.create_index(
        "ix_refresh_tokens_revoked",
        "refresh_tokens",
        ["revoked_at"],
        postgresql_where=sa.text("revoked_at IS NOT NULL"),
    )
    op.create_index(
        "ix_sessions_expiry_active",
        "sessions",
        ["absolute_expires_at"],
        postgresql_where=sa.text("revoked_at IS NULL"),
    )
    op.create_index(
        "ix_sessions_revoked",
        "sessions",
        ["revoked_at"],
        postgresql_where=sa.text("revoked_at IS NOT NULL"),
    )
    op.create_index(
        "ix_refresh_token_families_revoked",
        "refresh_token_families",
        ["revoked_at"],
        postgresql_where=sa.text("revoked_at IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_refresh_token_families_revoked", table_name="refresh_token_families")
    op.drop_index("ix_sessions_revoked", table_name="sessions")
    op.drop_index("ix_sessions_expiry_active", table_name="sessions")
    op.drop_index("ix_refresh_tokens_revoked", table_name="refresh_tokens")
    op.drop_index("ix_refresh_tokens_expiry_active", table_name="refresh_tokens")

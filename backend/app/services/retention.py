"""Authentication-record retention (A5-04-04).

Bounded, idempotent, batch-oriented purge of authentication records that
are already unusable (expired or revoked) and older than the configured
retention window. Invariants:

- never deletes a credential that is still valid;
- never deletes a session/token while a child row is still retained
  (explicit NOT EXISTS guards prevent accidental CASCADE fan-out);
- never touches audit_logs (separate Owner-governed policy);
- bounded batches keep runs short and safely retryable.
"""

import logging
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from sqlalchemy import CursorResult, delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.models import RefreshToken, RefreshTokenFamily, Session
from app.services.audit import record_audit

logger = logging.getLogger(__name__)


def _cutoff(now: datetime) -> datetime:
    return now - timedelta(days=get_settings().auth_retention_days)


async def purge_expired_auth_records(
    db: AsyncSession, *, now: datetime | None = None, batch_size: int | None = None
) -> dict[str, int]:
    """Delete expired/revoked auth records older than the retention window.

    Returns the per-table counts. One transaction, one audit entry;
    idempotent (a second run deletes nothing).
    """
    settings = get_settings()
    moment = now or datetime.now(UTC)
    cutoff = _cutoff(moment)
    batch = batch_size or settings.auth_retention_batch_size

    async def _bounded_delete(table, condition):  # noqa: ANN001 - internal helper
        ids = (await db.execute(select(table.id).where(condition).limit(batch))).scalars().all()
        if not ids:
            return 0
        result = cast(
            "CursorResult[Any]",
            await db.execute(delete(table).where(table.id.in_(ids))),
        )
        return result.rowcount or 0

    tokens_deleted = await _bounded_delete(
        RefreshToken,
        (RefreshToken.expires_at < cutoff) | (RefreshToken.revoked_at < cutoff),
    )

    sessions_deleted = await _bounded_delete(
        Session,
        (
            (Session.revoked_at < cutoff)
            | (Session.absolute_expires_at < cutoff)
            | (Session.idle_expires_at < cutoff)
        )
        & ~Session.id.in_(select(RefreshToken.session_id)),
    )

    families_deleted = await _bounded_delete(
        RefreshTokenFamily,
        (RefreshTokenFamily.revoked_at < cutoff)
        & ~RefreshTokenFamily.id.in_(select(Session.token_family_id))
        & ~RefreshTokenFamily.id.in_(select(RefreshToken.token_family_id)),
    )

    counts = {
        "refresh_tokens": tokens_deleted,
        "sessions": sessions_deleted,
        "refresh_token_families": families_deleted,
    }
    await record_audit(
        db,
        action="auth.retention_purge",
        resource_type="retention",
        detail={"cutoff": cutoff.isoformat(), **counts},
    )
    await db.commit()
    logger.info("Retention purge: %s", counts)
    return counts


async def count_retained_auth_records(db: AsyncSession) -> dict[str, int]:
    """Diagnostic helper for tests and observability."""
    tokens = await db.scalar(select(func.count()).select_from(RefreshToken))
    sessions = await db.scalar(select(func.count()).select_from(Session))
    families = await db.scalar(select(func.count()).select_from(RefreshTokenFamily))
    return {
        "refresh_tokens": int(tokens or 0),
        "sessions": int(sessions or 0),
        "refresh_token_families": int(families or 0),
    }

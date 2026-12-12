import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import AuditLog


async def record_audit(
    db: AsyncSession,
    *,
    action: str,
    request: Request | None = None,
    user_id: uuid.UUID | None = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    detail: dict[str, Any] | None = None,
) -> None:
    """Queue an audit log entry inside the caller's transaction.

    This function never commits: the caller owns the transaction and must
    commit, so the audited operation and its audit entry are atomic. If
    recording the audit fails, the caller must let the transaction roll back
    rather than commit a partial operation.
    """
    ip = request.client.host if request and request.client else None
    db.add(
        AuditLog(
            user_id=user_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            detail=detail,
            ip=ip,
            created_at=datetime.now(UTC),
        )
    )

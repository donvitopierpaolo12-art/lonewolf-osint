import base64
import uuid
from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, Query
from sqlalchemy import and_, or_, select

from app.auth.dependencies import (
    AnalystUser,
    CurrentUser,
    DbSession,
    require_investigation_access,
)
from app.core.errors import AppError
from app.models import Investigation, InvestigationMember, InvestigationStatus
from app.schemas.investigation import (
    InvestigationCreateIn,
    InvestigationOut,
    InvestigationUpdateIn,
    PageOfInvestigationsOut,
)
from app.services.audit import record_audit

router = APIRouter(prefix="/investigations", tags=["investigations"])


def _encode_cursor(created_at: datetime, inv_id: UUID) -> str:
    raw = f"{created_at.isoformat()}|{inv_id}"
    return base64.urlsafe_b64encode(raw.encode()).decode()


def _decode_cursor(cursor: str) -> tuple[datetime, UUID]:
    try:
        raw = base64.urlsafe_b64decode(cursor.encode()).decode()
        ts_raw, id_raw = raw.rsplit("|", 1)
        return datetime.fromisoformat(ts_raw), UUID(id_raw)
    except Exception as exc:
        raise AppError("Invalid pagination cursor.", status_code=400) from exc


def _out(inv: Investigation) -> InvestigationOut:
    return InvestigationOut(
        id=str(inv.id),
        title=inv.title,
        description=inv.description,
        objective=inv.objective,
        status=inv.status.value,
    )


@router.post("", response_model=InvestigationOut, status_code=201)
async def create_investigation(
    payload: InvestigationCreateIn, current: AnalystUser, db: DbSession
) -> InvestigationOut:
    user, _session = current
    inv = Investigation(
        title=payload.title,
        description=payload.description,
        objective=payload.objective,
        created_by=user.id,
    )
    db.add(inv)
    await db.flush()
    db.add(InvestigationMember(investigation_id=inv.id, user_id=user.id, role=user.role))
    await record_audit(
        db,
        user_id=user.id,
        action="investigations.create",
        resource_type="investigation",
        resource_id=str(inv.id),
    )
    await db.commit()
    return _out(inv)


@router.get("", response_model=PageOfInvestigationsOut)
async def list_investigations(
    current: CurrentUser,
    db: DbSession,
    cursor: str | None = Query(default=None, max_length=512),
    limit: int = Query(default=50, ge=1, le=100),
) -> PageOfInvestigationsOut:
    """Keyset-paginated, membership-scoped investigation list (A5-08).

    Ordering is (created_at DESC, id DESC) so pages are stable when rows
    share a timestamp; the opaque cursor carries the last (created_at, id)
    pair. Non-admin users only ever see investigations they belong to.
    """
    user, _session = current
    after = _decode_cursor(cursor) if cursor is not None else None
    query = select(Investigation).order_by(Investigation.created_at.desc(), Investigation.id.desc())
    if user.role != "admin":
        query = query.join(InvestigationMember).where(InvestigationMember.user_id == user.id)
    if after is not None:
        after_created, after_id = after
        query = query.where(
            or_(
                Investigation.created_at < after_created,
                and_(Investigation.created_at == after_created, Investigation.id < after_id),
            )
        )
    result = await db.execute(query.limit(limit + 1))
    rows = list(result.scalars())
    has_more = len(rows) > limit
    items = rows[:limit]
    next_cursor = _encode_cursor(items[-1].created_at, items[-1].id) if has_more and items else None
    return PageOfInvestigationsOut(items=[_out(i) for i in items], next_cursor=next_cursor)


@router.get("/{investigation_id}", response_model=InvestigationOut)
async def get_investigation(
    investigation_id: uuid.UUID, current: CurrentUser, db: DbSession
) -> InvestigationOut:
    inv = await require_investigation_access(db, current, investigation_id)
    return _out(inv)


@router.patch("/{investigation_id}", response_model=InvestigationOut)
async def update_investigation(
    investigation_id: uuid.UUID,
    payload: InvestigationUpdateIn,
    current: CurrentUser,
    db: DbSession,
) -> InvestigationOut:
    inv = await require_investigation_access(db, current, investigation_id, write=True)
    data = payload.model_dump(exclude_unset=True)
    if "status" in data:
        inv.status = InvestigationStatus(data.pop("status"))
    for field, value in data.items():
        setattr(inv, field, value)
    await record_audit(
        db,
        user_id=current[0].id,
        action="investigations.update",
        resource_type="investigation",
        resource_id=str(inv.id),
    )
    await db.commit()
    return _out(inv)

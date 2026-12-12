import uuid

from fastapi import APIRouter
from sqlalchemy import select

from app.auth.dependencies import (
    AnalystUser,
    CurrentUser,
    DbSession,
    require_investigation_access,
)
from app.models import Investigation, InvestigationMember, InvestigationStatus
from app.schemas.investigation import (
    InvestigationCreateIn,
    InvestigationOut,
    InvestigationUpdateIn,
)
from app.services.audit import record_audit

router = APIRouter(prefix="/investigations", tags=["investigations"])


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
        db, user_id=user.id, action="investigations.create", resource_type="investigation",
        resource_id=str(inv.id),
    )
    await db.commit()
    return _out(inv)


@router.get("", response_model=list[InvestigationOut])
async def list_investigations(current: CurrentUser, db: DbSession) -> list[InvestigationOut]:
    user, _session = current
    query = select(Investigation).order_by(Investigation.created_at.desc())
    if user.role != "admin":
        query = query.join(InvestigationMember).where(InvestigationMember.user_id == user.id)
    result = await db.execute(query)
    return [_out(i) for i in result.scalars()]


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
        db, user_id=current[0].id, action="investigations.update", resource_type="investigation",
        resource_id=str(inv.id),
    )
    await db.commit()
    return _out(inv)

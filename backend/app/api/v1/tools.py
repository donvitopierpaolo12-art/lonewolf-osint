from fastapi import APIRouter
from sqlalchemy import select

from app.auth.dependencies import CurrentUser, DbSession
from app.models import Tool
from app.schemas.investigation import ToolOut

router = APIRouter(prefix="/tools", tags=["tools"])


@router.get("", response_model=list[ToolOut])
async def list_tools(current: CurrentUser, db: DbSession) -> list[ToolOut]:
    result = await db.execute(select(Tool).order_by(Tool.provider, Tool.name))
    return [
        ToolOut(
            id=t.id,
            name=t.name,
            category=t.category,
            provider=t.provider,
            status=t.status.value,
            enabled=t.enabled,
        )
        for t in result.scalars()
    ]

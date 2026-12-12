"""M2.2 assistant API — investigation-scoped, citation-validated."""

import uuid
from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict, Field

from app.auth.dependencies import AnalystUser, DbSession, require_investigation_access
from app.core.errors import AppError
from app.services.assistant import (
    AssistantError,
    build_context,
    get_provider,
    validate_citations,
)
from app.services.audit import record_audit

router = APIRouter(prefix="/investigations/{investigation_id}/assistant", tags=["assistant"])


class AssistantIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task: str = Field(
        pattern="^(summarize|missing_information|suggest_queries|analyze)$",
        max_length=32,
    )
    question: str | None = Field(default=None, max_length=2000)


class AssistantOut(BaseModel):
    kind: str
    text: str
    citations: list[str]
    invalid_citations: list[str]
    provider: str


@router.post("", response_model=AssistantOut)
async def ask(
    investigation_id: uuid.UUID, payload: AssistantIn, current: AnalystUser, db: DbSession
) -> AssistantOut:
    inv = await require_investigation_access(db, current, investigation_id, write=True)
    context = await build_context(db, inv.id)
    provider = get_provider()
    try:
        output = await provider.analyze(payload.task, payload.question or "", context)
    except AssistantError as exc:
        raise AppError(str(exc), status_code=503) from exc
    valid, invalid = await validate_citations(db, inv.id, output.citations)
    await record_audit(
        db,
        user_id=current[0].id,
        action="assistant.query",
        resource_type="investigation",
        resource_id=str(inv.id),
        detail={"task": payload.task, "provider": provider.name},
    )
    await db.commit()
    return AssistantOut(
        kind=output.kind,
        text=output.text,
        citations=valid,
        invalid_citations=invalid,
        provider=provider.name,
    )


@router.get("/status")
async def status(_current: AnalystUser) -> dict[str, Any]:
    provider = get_provider()
    return {
        "provider": provider.name,
        "live_integration": "AVAILABLE" if provider.name != "mock" else "BLOCKED",
    }

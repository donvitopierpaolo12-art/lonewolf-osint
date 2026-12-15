"""M2.3 Investigation Workspace API — notes, attachments, timeline,
activity and export. All endpoints enforce investigation-level RBAC via
require_investigation_access; every sensitive action is audited."""

import hashlib
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, File, Form, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from app.auth.dependencies import AnalystUser, CurrentUser, DbSession, require_investigation_access
from app.core.errors import AppError
from app.models import (
    Attachment,
    Collection,
    EntityRelationship,
    Evidence,
    Investigation,
    Note,
)
from app.services.audit import record_audit

router = APIRouter(prefix="/investigations/{investigation_id}/workspace", tags=["workspace"])

_MAX_ATTACHMENT_BYTES = 2 * 1024 * 1024
_ALLOWED_MIME = {
    "text/plain": ".txt",
    "text/csv": ".csv",
    "application/json": ".json",
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "application/pdf": ".pdf",
}


class NoteIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    body: str = Field(min_length=1, max_length=10000)


class NoteOut(BaseModel):
    id: str
    author_id: str | None
    body: str
    created_at: str


class AttachmentMetaOut(BaseModel):
    id: str
    filename: str
    mime: str
    size: int
    sha256: str
    created_at: str


class TimelineEventOut(BaseModel):
    kind: str
    at: str
    ref: str
    summary: str


def _note_out(n: Note) -> NoteOut:
    return NoteOut(
        id=str(n.id),
        author_id=str(n.author_id) if n.author_id else None,
        body=n.body,
        created_at=n.created_at.isoformat(),
    )


@router.post("/notes", response_model=NoteOut, status_code=201)
async def create_note(
    investigation_id: uuid.UUID, payload: NoteIn, current: AnalystUser, db: DbSession
) -> NoteOut:
    inv = await require_investigation_access(db, current, investigation_id, write=True)
    note = Note(investigation_id=inv.id, author_id=current[0].id, body=payload.body)
    db.add(note)
    await db.flush()
    await record_audit(
        db,
        user_id=current[0].id,
        action="workspace.note.create",
        resource_type="note",
        resource_id=str(note.id),
        detail={"investigation_id": str(inv.id)},
    )
    await db.commit()
    return _note_out(note)


@router.get("/notes", response_model=list[NoteOut])
async def list_notes(
    investigation_id: uuid.UUID, current: CurrentUser, db: DbSession
) -> list[NoteOut]:
    inv = await require_investigation_access(db, current, investigation_id)
    result = await db.execute(
        select(Note)
        .where(Note.investigation_id == inv.id)
        .order_by(Note.created_at.desc(), Note.id.desc())
        .limit(200)
    )
    return [_note_out(n) for n in result.scalars()]


@router.post("/attachments", response_model=AttachmentMetaOut, status_code=201)
async def upload_attachment(
    investigation_id: uuid.UUID,
    current: AnalystUser,
    db: DbSession,
    file: Annotated[UploadFile, File()],
    note: str | None = Form(default=None),
) -> AttachmentMetaOut:
    inv = await require_investigation_access(db, current, investigation_id, write=True)
    mime = file.content_type or "application/octet-stream"
    if mime not in _ALLOWED_MIME:
        raise AppError(f"MIME type {mime} is not allowed.", status_code=400)
    data = await file.read()
    if len(data) > _MAX_ATTACHMENT_BYTES:
        raise AppError("Attachment exceeds the 2 MiB limit.", status_code=400)
    if not data:
        raise AppError("Empty attachment.", status_code=400)
    filename = (file.filename or "attachment")[:255]
    sha = hashlib.sha256(data).hexdigest()
    attachment = Attachment(
        investigation_id=inv.id,
        uploader_id=current[0].id,
        filename=filename,
        mime=mime,
        size=len(data),
        sha256=sha,
        content=data,
    )
    db.add(attachment)
    await db.flush()
    await record_audit(
        db,
        user_id=current[0].id,
        action="workspace.attachment.upload",
        resource_type="attachment",
        resource_id=str(attachment.id),
        detail={"investigation_id": str(inv.id), "sha256": sha, "note": (note or "")[:200]},
    )
    await db.commit()
    return AttachmentMetaOut(
        id=str(attachment.id),
        filename=attachment.filename,
        mime=attachment.mime,
        size=attachment.size,
        sha256=sha,
        created_at=attachment.created_at.isoformat(),
    )


@router.get("/attachments", response_model=list[AttachmentMetaOut])
async def list_attachments(
    investigation_id: uuid.UUID, current: CurrentUser, db: DbSession
) -> list[AttachmentMetaOut]:
    inv = await require_investigation_access(db, current, investigation_id)
    result = await db.execute(
        select(Attachment)
        .where(Attachment.investigation_id == inv.id)
        .order_by(Attachment.created_at.desc())
        .limit(200)
    )
    return [
        AttachmentMetaOut(
            id=str(a.id),
            filename=a.filename,
            mime=a.mime,
            size=a.size,
            sha256=a.sha256,
            created_at=a.created_at.isoformat(),
        )
        for a in result.scalars()
    ]


@router.get("/attachments/{attachment_id}/download")
async def download_attachment(
    investigation_id: uuid.UUID,
    attachment_id: uuid.UUID,
    current: CurrentUser,
    db: DbSession,
) -> Response:
    inv = await require_investigation_access(db, current, investigation_id)
    att = await db.get(Attachment, attachment_id)
    if att is None or att.investigation_id != inv.id:
        raise AppError("Attachment not found.", status_code=404)
    safe = att.filename.replace('"', "").replace("\r", "").replace("\n", "")
    return Response(
        content=att.content,
        media_type=att.mime,
        headers={
            "Content-Disposition": f'attachment; filename="{safe}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/timeline", response_model=list[TimelineEventOut])
async def timeline(
    investigation_id: uuid.UUID, current: CurrentUser, db: DbSession
) -> list[TimelineEventOut]:
    inv = await require_investigation_access(db, current, investigation_id)
    events: list[TimelineEventOut] = []
    evidence = (
        (
            await db.execute(
                select(Evidence)
                .where(Evidence.investigation_id == inv.id)
                .order_by(Evidence.retrieved_at.desc())
                .limit(100)
            )
        )
        .scalars()
        .all()
    )
    for e in evidence:
        events.append(
            TimelineEventOut(
                kind="evidence",
                at=e.retrieved_at.isoformat(),
                ref=str(e.id),
                summary=f"{e.provider}: {e.source_url[:120]}",
            )
        )
    edges = (
        (
            await db.execute(
                select(EntityRelationship)
                .where(EntityRelationship.investigation_id == inv.id)
                .order_by(EntityRelationship.collected_at.desc())
                .limit(100)
            )
        )
        .scalars()
        .all()
    )
    for r in edges:
        events.append(
            TimelineEventOut(
                kind="relationship",
                at=r.collected_at.isoformat(),
                ref=str(r.id),
                summary=f"{r.relation.value} ({r.method.value}, {r.verification.value})",
            )
        )
    notes = (
        (await db.execute(select(Note).where(Note.investigation_id == inv.id).limit(100)))
        .scalars()
        .all()
    )
    for n in notes:
        events.append(
            TimelineEventOut(
                kind="note",
                at=n.created_at.isoformat(),
                ref=str(n.id),
                summary=n.body[:120],
            )
        )
    events.sort(key=lambda ev: ev.at, reverse=True)
    return events[:200]


@router.get("/activity", response_model=list[TimelineEventOut])
async def activity(
    investigation_id: uuid.UUID, current: CurrentUser, db: DbSession
) -> list[TimelineEventOut]:
    inv = await require_investigation_access(db, current, investigation_id)
    events: list[TimelineEventOut] = []
    collections = (
        (
            await db.execute(
                select(Collection)
                .where(Collection.investigation_id == inv.id)
                .order_by(Collection.created_at.desc())
                .limit(100)
            )
        )
        .scalars()
        .all()
    )
    for c in collections:
        events.append(
            TimelineEventOut(
                kind="collection",
                at=c.created_at.isoformat(),
                ref=str(c.id),
                summary=f"{c.connector_id}/{c.capability} → {c.status.value}",
            )
        )
    notes = (
        (await db.execute(select(Note).where(Note.investigation_id == inv.id).limit(100)))
        .scalars()
        .all()
    )
    for n in notes:
        events.append(
            TimelineEventOut(
                kind="note", at=n.created_at.isoformat(), ref=str(n.id), summary="note added"
            )
        )
    events.sort(key=lambda ev: ev.at, reverse=True)
    return events[:200]


@router.get("/export")
async def export(
    investigation_id: uuid.UUID, current: CurrentUser, db: DbSession
) -> dict[str, Any]:
    _user, _session = current
    inv = await require_investigation_access(db, current, investigation_id, write=True)
    inv_row = await db.get(Investigation, inv.id)
    assert inv_row is not None
    notes = (await db.execute(select(Note).where(Note.investigation_id == inv.id))).scalars().all()
    evidence = (
        (await db.execute(select(Evidence).where(Evidence.investigation_id == inv.id)))
        .scalars()
        .all()
    )
    edges = (
        (
            await db.execute(
                select(EntityRelationship).where(EntityRelationship.investigation_id == inv.id)
            )
        )
        .scalars()
        .all()
    )
    attachments = (
        (await db.execute(select(Attachment).where(Attachment.investigation_id == inv.id)))
        .scalars()
        .all()
    )
    await record_audit(
        db,
        user_id=current[0].id,
        action="workspace.export",
        resource_type="investigation",
        resource_id=str(inv.id),
        detail={"evidence": len(evidence), "edges": len(edges)},
    )
    await db.commit()
    return {
        "investigation": {
            "id": str(inv_row.id),
            "title": inv_row.title,
            "status": inv_row.status.value,
            "created_at": inv_row.created_at.isoformat(),
        },
        "notes": [{"id": str(n.id), "body": n.body} for n in notes],
        "evidence": [
            {
                "id": str(e.id),
                "provider": e.provider,
                "source_url": e.source_url,
                "retrieved_at": e.retrieved_at.isoformat(),
                "content": e.content,
            }
            for e in evidence
        ],
        "relationships": [
            {
                "id": str(r.id),
                "relation": r.relation.value,
                "evidence_id": str(r.evidence_id),
                "verification": r.verification.value,
                "confidence": float(r.confidence),
            }
            for r in edges
        ],
        "attachments": [
            {"id": str(a.id), "filename": a.filename, "sha256": a.sha256} for a in attachments
        ],
    }

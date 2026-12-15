"""Operator API for the job system (A5-08 dead-letter lifecycle).

Admin-only inspection, statistics and replay. Replay is authorized,
audited and preserves idempotency: only terminal states (dead, error,
cancelled) can be replayed, and the ARQ deduplication key is the job id.
"""

import uuid
from typing import Any, cast

from fastapi import APIRouter
from sqlalchemy import CursorResult, func, select, update

from app.auth.dependencies import AdminUser, DbSession
from app.core.errors import ConflictError, NotFoundError
from app.models import Job, JobStatus
from app.schemas.investigation import JobOut, JobStatsOut, PageOfJobsOut
from app.services.audit import record_audit
from app.workers.worker import enqueue_job_id

router = APIRouter(prefix="/jobs", tags=["jobs"])


def _out(job: Job) -> JobOut:
    return JobOut(
        id=str(job.id),
        status=job.status.value,
        attempts=job.attempts,
        max_retries=job.max_retries,
        error=job.error,
        error_class=job.error_class,
        job_key=job.job_key,
        created_at=job.created_at.isoformat() if job.created_at else None,
        finished_at=job.finished_at.isoformat() if job.finished_at else None,
    )


@router.get("", response_model=PageOfJobsOut)
async def list_jobs(
    admin: AdminUser,
    db: DbSession,
    status: str | None = None,
    cursor: str | None = None,
    limit: int = 50,
) -> PageOfJobsOut:
    _admin, _session = admin
    query = select(Job).order_by(Job.created_at.desc(), Job.id.desc()).limit(limit + 1)
    if status is not None:
        query = query.where(Job.status == JobStatus(status))
    if cursor is not None:
        try:
            raw_id = uuid.UUID(cursor)
        except ValueError as exc:
            raise NotFoundError("Invalid cursor.") from exc
        query = query.where(Job.id == raw_id)
    result = await db.execute(query)
    rows = list(result.scalars())
    has_more = len(rows) > limit
    items = rows[:limit]
    return PageOfJobsOut(
        items=[_out(j) for j in items],
        next_cursor=str(items[-1].id) if has_more and items else None,
    )


@router.get("/stats", response_model=JobStatsOut)
async def job_stats(admin: AdminUser, db: DbSession) -> JobStatsOut:
    _admin, _session = admin
    result = await db.execute(select(Job.status, func.count()).group_by(Job.status))
    counts = {status.value: count for status, count in result.all()}
    return JobStatsOut(
        queued=counts.get("queued", 0),
        running=counts.get("running", 0),
        done=counts.get("done", 0),
        error=counts.get("error", 0),
        dead=counts.get("dead", 0),
        stuck=counts.get("stuck", 0),
        cancelled=counts.get("cancelled", 0),
    )


@router.post("/{job_id}/replay", response_model=JobOut)
async def replay_job(job_id: uuid.UUID, admin: AdminUser, db: DbSession) -> JobOut:
    admin_obj, _session = admin
    result = await db.execute(select(Job).where(Job.id == job_id))
    job = result.scalar_one_or_none()
    if job is None:
        raise NotFoundError("Job not found.")
    if job.status not in (JobStatus.dead, JobStatus.error, JobStatus.cancelled):
        raise ConflictError(f"Job in status {job.status.value} cannot be replayed.")
    result = cast(
        "CursorResult[Any]",
        await db.execute(
            update(Job)
            .where(Job.id == job.id, Job.status == job.status)
            .values(
                status=JobStatus.queued,
                lease_token=None,
                lease_expires_at=None,
                finished_at=None,
                error=None,
                error_class=None,
            )
        ),
    )
    if result.rowcount != 1:
        await db.rollback()
        raise ConflictError("Job state changed; replay rejected.")
    await record_audit(
        db,
        user_id=admin_obj.id,
        action="jobs.replay",
        resource_type="job",
        resource_id=str(job.id),
        detail={"from_status": job.status.value},
    )
    await db.commit()
    await enqueue_job_id({}, str(job.id))
    refreshed = await db.get(Job, job.id)
    if refreshed is None:
        raise NotFoundError("Job not found.")
    return _out(refreshed)

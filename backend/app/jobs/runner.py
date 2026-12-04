import logging
import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Job, JobEffect

logger = logging.getLogger(__name__)


async def create_job(
    db: AsyncSession,
    *,
    tool_id: str | None,
    created_by: uuid.UUID | None,
    effect: JobEffect = JobEffect.readonly,
    job_key: str | None = None,
    enqueue=None,
) -> Job:
    """Persist the job (PostgreSQL is the source of truth), then deliver it.

    If the DB commit succeeds but Redis delivery fails (or ``enqueue`` is
    not provided), the job stays ``queued`` and the reconciler re-enqueues
    it later — delivery is at-least-once, never exactly-once.
    """
    job = Job(tool_id=tool_id, created_by=created_by, effect=effect, job_key=job_key)
    db.add(job)
    await db.commit()
    await db.refresh(job)

    if enqueue is not None:
        delivered = await enqueue(str(job.id))
        if not delivered:
            logger.warning(
                "Job %s persisted but not delivered to Redis; reconciler will retry.",
                job.id,
            )
    return job

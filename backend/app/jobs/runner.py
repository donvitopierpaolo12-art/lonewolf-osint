import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Job, JobEffect


async def create_job(
    db: AsyncSession,
    *,
    tool_id: str | None,
    created_by: uuid.UUID | None,
    effect: JobEffect = JobEffect.readonly,
    job_key: str | None = None,
) -> Job:
    job = Job(tool_id=tool_id, created_by=created_by, effect=effect, job_key=job_key)
    db.add(job)
    await db.commit()
    await db.refresh(job)
    return job

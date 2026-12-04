import logging
import uuid
from datetime import UTC, datetime, timedelta

from arq import cron
from sqlalchemy import select, update

from app.core.config import get_settings
from app.core.timeutils import ensure_utc
from app.db.session import get_sessionmaker
from app.models import Job, JobStatus

logger = logging.getLogger(__name__)

LEASE_SECONDS = 300
HEARTBEAT_SECONDS = 30


async def startup(ctx: dict) -> None:
    settings = get_settings()
    ctx["db_sessionmaker"] = get_sessionmaker()
    logger.info("LONEWOLF worker started (env=%s)", settings.environment)


async def shutdown(ctx: dict) -> None:
    logger.info("LONEWOLF worker stopped.")


async def demo_job(ctx: dict, job_id: str) -> str:
    """Claim a queued job atomically and mark it done (foundation demo job)."""
    async with ctx["db_sessionmaker"]() as db:
        claimed = await db.execute(
            update(Job)
            .where(Job.id == uuid.UUID(job_id), Job.status == JobStatus.queued)
            .values(
                status=JobStatus.running,
                lease_token=uuid.uuid4(),
                worker_id=ctx.get("worker_id", "demo"),
                heartbeat_at=datetime.now(UTC),
                lease_expires_at=datetime.now(UTC) + timedelta(seconds=LEASE_SECONDS),
            )
            .returning(Job.id)
        )
        row = claimed.first()
        if row is None:
            return "job-not-claimable"
        lease_token = await db.scalar(
            select(Job.lease_token).where(Job.id == row[0])
        )
        await db.commit()

        job = await db.get(Job, row[0])
        if job is None or ensure_utc(job.lease_expires_at) <= datetime.now(UTC):
            return "fenced-out"
        finished = await db.execute(
            update(Job)
            .where(
                Job.id == job.id,
                Job.status == JobStatus.running,
                Job.lease_token == lease_token,
            )
            .values(status=JobStatus.done, finished_at=datetime.now(UTC))
            .returning(Job.id)
        )
        if finished.first() is None:
            return "fenced-out"
        await db.commit()
        return "done"


async def reconcile_jobs(ctx: dict) -> int:
    """Reconciler: mark running jobs with expired leases as stuck.

    The lease expiry comparison happens in Python (with ensure_utc) so the
    behavior is identical on PostgreSQL and on SQLite-based tests; the
    final UPDATE is conditional on id + status to stay race-safe.
    """
    now = datetime.now(UTC)
    actions = 0
    async with ctx["db_sessionmaker"]() as db:
        candidates = await db.execute(
            select(Job).where(
                Job.status == JobStatus.running,
                Job.lease_expires_at.is_not(None),
            )
        )
        for job in candidates.scalars():
            if ensure_utc(job.lease_expires_at) > now:
                continue
            result = await db.execute(
                update(Job)
                .where(Job.id == job.id, Job.status == JobStatus.running)
                .values(status=JobStatus.stuck)
                .execution_options(synchronize_session=False)
            )
            actions += result.rowcount or 0
        await db.commit()
    return actions


class WorkerSettings:
    functions = [demo_job, reconcile_jobs]
    cron_jobs = [cron(reconcile_jobs, second={0}, unique=True)]
    on_startup = startup
    on_shutdown = shutdown
    job_timeout = 600
    max_retries = 3
    health_check_interval = 30

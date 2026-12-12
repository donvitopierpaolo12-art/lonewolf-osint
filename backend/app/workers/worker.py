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
QUEUED_GRACE_SECONDS = 60

JOB_HANDLER = "run_job"


async def enqueue_job_id(ctx: dict, job_id: str) -> bool:
    """Enqueue an ARQ task keyed by the DB job id (deduplicated by ARQ)."""
    redis = ctx.get("redis")
    if redis is None:
        return False
    enqueued = await redis.enqueue_job(
        JOB_HANDLER, job_id, _job_id=job_id
    )
    return enqueued is not None


async def startup(ctx: dict) -> None:
    settings = get_settings()
    ctx["db_sessionmaker"] = get_sessionmaker()
    logger.info("LONEWOLF worker started (env=%s)", settings.environment)


async def shutdown(ctx: dict) -> None:
    logger.info("LONEWOLF worker stopped.")


async def run_job(ctx: dict, job_id: str) -> str:
    """Claim a queued job atomically and mark it done (foundation handler).

    Delivery is at-least-once: the conditional UPDATE with the claimed
    lease token fences any worker whose lease has expired or been
    superseded. No exactly-once guarantee is claimed.
    """
    async with ctx["db_sessionmaker"]() as db:
        claimed = await db.execute(
            update(Job)
            .where(Job.id == uuid.UUID(job_id), Job.status == JobStatus.queued)
            .values(
                status=JobStatus.running,
                lease_token=uuid.uuid4(),
                worker_id=ctx.get("worker_id", "worker"),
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
    """Reconciler: PostgreSQL is the source of truth.

    - running jobs with expired leases become stuck (lease fencing keeps
      any late writer out);
    - queued jobs that were never delivered to Redis (e.g. Redis was down
      at enqueue time, or a crash happened between commit and enqueue) are
      re-enqueued with the DB id as the ARQ job id, so duplicates are
      deduplicated and delivery stays at-least-once.
    """
    now = datetime.now(UTC)
    actions = 0
    enqueue = ctx.get("enqueue", enqueue_job_id)
    async with ctx["db_sessionmaker"]() as db:
        running = await db.execute(
            select(Job).where(
                Job.status == JobStatus.running,
                Job.lease_expires_at.is_not(None),
            )
        )
        for job in running.scalars():
            if ensure_utc(job.lease_expires_at) > now:
                continue
            result = await db.execute(
                update(Job)
                .where(Job.id == job.id, Job.status == JobStatus.running)
                .values(status=JobStatus.stuck)
                .execution_options(synchronize_session=False)
            )
            actions += result.rowcount or 0

        stale_queued = await db.execute(
            select(Job).where(
                Job.status == JobStatus.queued,
                Job.created_at.is_not(None),
            )
        )
        for job in stale_queued.scalars():
            if ensure_utc(job.created_at) > now - timedelta(
                seconds=QUEUED_GRACE_SECONDS
            ):
                continue
            delivered = await enqueue(ctx, str(job.id))
            if delivered:
                actions += 1
                logger.info("Re-enqueued undelivered job %s", job.id)
            else:
                logger.warning(
                    "Could not re-enqueue job %s (Redis unavailable); will retry.",
                    job.id,
                )
        await db.commit()
    return actions


async def purge_auth_records(ctx: dict) -> dict[str, int]:
    """Hourly retention sweep (A5-04-04): delete unusable auth records past
    the configured retention window.

    Asynchronous by design (never runs on an authentication path), bounded
    by auth_retention_batch_size, idempotent, and safe to retry: every batch
    only touches records that are expired or revoked and older than the
    configured retention window. audit_logs are never touched here.
    """
    from app.services.retention import purge_expired_auth_records

    async with ctx["db_sessionmaker"]() as db:
        return await purge_expired_auth_records(db)


class WorkerSettings:
    functions = [run_job, reconcile_jobs, purge_auth_records]
    cron_jobs = [
        cron(reconcile_jobs, second={0}, unique=True),
        # A5-04-04: hourly, bounded, idempotent retention purge. Failures are
        # retried by ARQ (max_retries) and the purge is safe to re-run.
        cron(purge_auth_records, minute={0}, unique=True),
    ]
    on_startup = startup
    on_shutdown = shutdown
    job_timeout = 600
    max_retries = 3
    health_check_interval = 30

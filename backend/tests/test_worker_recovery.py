import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.jobs.runner import create_job
from app.models import Job, JobEffect, JobStatus
from app.workers import worker
from app.workers.worker import reconcile_jobs, run_job


async def _add_job(db_sessionmaker, **kwargs) -> Job:
    async with db_sessionmaker() as db:
        job = Job(tool_id="demo", **kwargs)
        db.add(job)
        await db.commit()
        await db.refresh(job)
        return job


async def _get_job(db_sessionmaker, job_id) -> Job:
    async with db_sessionmaker() as db:
        return await db.get(Job, job_id)


async def test_run_job_claims_and_completes(db_sessionmaker):
    job = await _add_job(db_sessionmaker, status=JobStatus.queued)
    ctx = {"db_sessionmaker": db_sessionmaker}

    assert await run_job(ctx, str(job.id)) == "done"

    after = await _get_job(db_sessionmaker, job.id)
    assert after.status == JobStatus.done
    assert after.finished_at is not None


async def test_run_job_fenced_when_lease_expired(db_sessionmaker, monkeypatch):
    monkeypatch.setattr(worker, "LEASE_SECONDS", 0)
    job = await _add_job(db_sessionmaker, status=JobStatus.queued)
    ctx = {"db_sessionmaker": db_sessionmaker}

    assert await run_job(ctx, str(job.id)) == "fenced-out"

    after = await _get_job(db_sessionmaker, job.id)
    assert after.status == JobStatus.running
    assert after.finished_at is None


async def test_run_job_not_claimable_when_not_queued(db_sessionmaker):
    job = await _add_job(
        db_sessionmaker,
        status=JobStatus.running,
        lease_token=uuid.uuid4(),
        worker_id="other-worker",
        lease_expires_at=datetime.now(UTC) + timedelta(seconds=60),
    )
    ctx = {"db_sessionmaker": db_sessionmaker}

    assert await run_job(ctx, str(job.id)) == "job-not-claimable"

    after = await _get_job(db_sessionmaker, job.id)
    assert after.worker_id == "other-worker"


async def test_reconciler_marks_expired_lease_as_stuck(db_sessionmaker, seed_users):
    async with db_sessionmaker() as db:
        db.add(
            Job(
                tool_id="demo",
                status=JobStatus.running,
                lease_token=uuid.uuid4(),
                worker_id="w1",
                lease_expires_at=datetime.now(UTC) - timedelta(seconds=10),
                heartbeat_at=datetime.now(UTC) - timedelta(seconds=10),
            )
        )
        db.add(Job(tool_id="demo", status=JobStatus.queued))
        await db.commit()

    ctx = {"db_sessionmaker": db_sessionmaker, "enqueue": None}
    actions = await reconcile_jobs(ctx)
    assert actions >= 1

    async with db_sessionmaker() as db:
        jobs = (await db.execute(select(Job))).scalars().all()
        by_status = {j.status for j in jobs}
        assert JobStatus.stuck in by_status
        assert JobStatus.queued in by_status


async def test_reconciler_reenqueues_stale_queued_job(db_sessionmaker):
    delivered: list[str] = []

    async def enqueue(_ctx, job_id: str) -> bool:
        delivered.append(job_id)
        return True

    job = await _add_job(
        db_sessionmaker,
        status=JobStatus.queued,
        created_at=datetime.now(UTC) - timedelta(minutes=30),
    )
    ctx = {"db_sessionmaker": db_sessionmaker, "enqueue": enqueue}

    await reconcile_jobs(ctx)

    assert delivered == [str(job.id)]
    after = await _get_job(db_sessionmaker, job.id)
    assert after.status == JobStatus.queued


async def test_reconciler_skips_fresh_queued_job(db_sessionmaker):
    delivered: list[str] = []

    async def enqueue(_ctx, job_id: str) -> bool:
        delivered.append(job_id)
        return True

    await _add_job(db_sessionmaker, status=JobStatus.queued)
    ctx = {"db_sessionmaker": db_sessionmaker, "enqueue": enqueue}

    await reconcile_jobs(ctx)

    assert delivered == []


async def test_reconciler_keeps_queued_job_when_redis_unavailable(db_sessionmaker):
    async def enqueue(_ctx, _job_id: str) -> bool:
        return False

    job = await _add_job(
        db_sessionmaker,
        status=JobStatus.queued,
        created_at=datetime.now(UTC) - timedelta(minutes=30),
    )
    ctx = {"db_sessionmaker": db_sessionmaker, "enqueue": enqueue}

    await reconcile_jobs(ctx)

    after = await _get_job(db_sessionmaker, job.id)
    assert after.status == JobStatus.queued


async def test_create_job_without_enqueue_stays_queued(db_sessionmaker):
    async with db_sessionmaker() as db:
        job = await create_job(
            db, tool_id="demo", created_by=None, effect=JobEffect.readonly
        )
        assert job.status == JobStatus.queued


async def test_create_job_enqueues_after_commit(db_sessionmaker):
    delivered: list[str] = []

    async def enqueue(job_id: str) -> bool:
        delivered.append(job_id)
        return True

    async with db_sessionmaker() as db:
        job = await create_job(
            db,
            tool_id="demo",
            created_by=None,
            effect=JobEffect.readonly,
            enqueue=enqueue,
        )

    assert delivered == [str(job.id)]


async def test_create_job_reports_failed_delivery(db_sessionmaker):
    async def enqueue(_job_id: str) -> bool:
        return False

    async with db_sessionmaker() as db:
        job = await create_job(
            db,
            tool_id="demo",
            created_by=None,
            effect=JobEffect.readonly,
            enqueue=enqueue,
        )

    after = await _get_job(db_sessionmaker, job.id)
    assert after.status == JobStatus.queued

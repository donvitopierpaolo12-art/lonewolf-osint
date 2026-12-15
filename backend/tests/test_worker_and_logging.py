import logging
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.core.logging import SecretRedactingFilter
from app.models import Job, JobStatus
from app.workers.worker import reconcile_jobs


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

    ctx = {"db_sessionmaker": db_sessionmaker}
    actions = await reconcile_jobs(ctx)
    assert actions == 1

    async with db_sessionmaker() as db:
        jobs = (await db.execute(select(Job))).scalars().all()
        by_status = {j.status for j in jobs}
        assert JobStatus.stuck in by_status
        assert JobStatus.queued in by_status


def test_redacting_filter_masks_secrets():
    record = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname="x",
        lineno=1,
        msg="request with authorization: Bearer abc.def and password=hunter2",
        args=(),
        exc_info=None,
    )
    SecretRedactingFilter().filter(record)
    message = record.getMessage()
    assert "abc.def" not in message
    assert "hunter2" not in message
    assert "[REDACTED]" in message

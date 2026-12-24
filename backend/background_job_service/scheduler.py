import logging
import os
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from backend.background_job_service.database import SessionLocal
from backend.background_job_service.messaging import enqueue_job, publish_job_event
from backend.background_job_service.models import Job
from backend.observability.health import record_worker_heartbeat
from backend.observability.logging import configure_logging

configure_logging("background-job-scheduler")
logger = logging.getLogger(__name__)

STALE_JOB_TIMEOUT_SECONDS = int(os.getenv("STALE_JOB_TIMEOUT_SECONDS", "300"))
SCHEDULER_POLL_SECONDS = float(os.getenv("SCHEDULER_POLL_SECONDS", "2"))


def enqueue_due_retries(session_factory=SessionLocal) -> int:
    """Enqueue queued jobs whose next_retry_at has arrived. Returns count enqueued."""
    db = session_factory()
    enqueued = 0

    try:
        now = datetime.now(timezone.utc)
        stmt = (
            select(Job)
            .where(
                Job.status == "queued",
                Job.next_retry_at.is_not(None),
                Job.next_retry_at <= now,
            )
            .order_by(Job.next_retry_at)
        )
        if db.bind is not None and db.bind.dialect.name == "postgresql":
            stmt = stmt.with_for_update(skip_locked=True)

        jobs = db.scalars(stmt).all()

        for job in jobs:
            try:
                enqueue_job(job.id, job.retry_count)
                job.next_retry_at = None
                db.commit()
                enqueued += 1
                logger.info("Re-enqueued job %s for retry attempt %s", job.id, job.retry_count + 1)
            except Exception:
                db.rollback()
                logger.exception("Failed to re-enqueue job %s", job.id)

    except Exception:
        db.rollback()
        logger.exception("Scheduler retry polling error")
    finally:
        db.close()

    return enqueued


def recover_stale_jobs(
    session_factory=SessionLocal,
    timeout_seconds: int = STALE_JOB_TIMEOUT_SECONDS,
) -> int:
    """Recover jobs stuck in 'in_progress' longer than timeout_seconds."""
    db = session_factory()
    recovered = 0

    try:
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=timeout_seconds)
        stmt = select(Job).where(
            Job.status == "in_progress",
            Job.updated_at <= cutoff,
        )
        if db.bind is not None and db.bind.dialect.name == "postgresql":
            stmt = stmt.with_for_update(skip_locked=True)

        stale_jobs = db.scalars(stmt).all()

        for job in stale_jobs:
            job.retry_count += 1
            job.error_message = "Worker timed out while processing job"

            if job.retry_count < job.max_retries:
                delay = 2 ** job.retry_count
                job.status = "queued"
                job.next_retry_at = datetime.now(timezone.utc) + timedelta(seconds=delay)
                event_type = "job.retry_scheduled"
            else:
                job.status = "failed"
                job.next_retry_at = None
                event_type = "job.failed"

            db.commit()
            recovered += 1
            logger.warning("Recovered stale job %s -> %s", job.id, job.status)

            try:
                publish_job_event(event_type, job.id, {"job_type": job.job_type, "retry_count": job.retry_count})
            except Exception:
                logger.warning("Failed to publish event %s for stale job %s", event_type, job.id)

    except Exception:
        db.rollback()
        logger.exception("Stale job recovery error")
    finally:
        db.close()

    return recovered


def run_scheduler():
    logger.info("Background job scheduler started")
    while True:
        record_worker_heartbeat("background-job-scheduler", ttl_seconds=30)
        enqueue_due_retries()
        recover_stale_jobs()
        time.sleep(SCHEDULER_POLL_SECONDS)


if __name__ == "__main__":
    run_scheduler()

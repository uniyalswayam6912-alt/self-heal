import atexit
import json
import logging
import os
import socket
import time
from datetime import datetime, timedelta, timezone

from kafka import KafkaConsumer
from sqlalchemy import func, update

from backend.background_job_service.database import SessionLocal
from backend.background_job_service.handlers import NonRetryableJobError, execute_job
from backend.background_job_service.messaging import (
    get_kafka_bootstrap_servers,
    publish_job_event,
)
from backend.background_job_service.models import Job
from backend.failure_simulator.simulator import get_active_simulation
from backend.observability.health import (
    expire_worker_heartbeat,
    get_worker_instance_id,
    record_worker_heartbeat,
    remove_worker_heartbeat,
)
from backend.observability.logging import configure_logging
from backend.observability.metrics import (
    BACKGROUND_JOB_DURATION_SECONDS,
    BACKGROUND_JOBS_TOTAL,
)

configure_logging("background-job-worker")
logger = logging.getLogger(__name__)
WORKER_INSTANCE_ID = get_worker_instance_id()
atexit.register(remove_worker_heartbeat, "background-job-worker", WORKER_INSTANCE_ID)


def _safe_publish_event(event_type: str, job_id: int, extra: dict | None = None) -> None:
    try:
        publish_job_event(event_type, job_id, extra=extra)
    except Exception:
        logger.warning("Failed to publish Kafka event %s for job %s", event_type, job_id, exc_info=True)


def _parse_input_data(raw_input: str | None) -> dict:
    if raw_input is None:
        return {}
    try:
        parsed = json.loads(raw_input)
    except ValueError as exc:
        raise NonRetryableJobError(f"Invalid JSON input_data: {exc}") from exc
    if parsed is None:
        return {}
    if not isinstance(parsed, dict):
        raise NonRetryableJobError("Job input_data must be a JSON object")
    return parsed


def process_job(job_id: int, session_factory=SessionLocal) -> str:
    """Process a single queued job.

    Returns one of: 'completed', 'retry_scheduled', 'failed', or 'skipped'.
    """
    db = session_factory()
    claimed = False

    try:
        # Atomically claim the job to prevent duplicate concurrent execution.
        claim_result = db.execute(
            update(Job)
            .where(Job.id == job_id, Job.status == "queued")
            .values(
                status="in_progress",
                next_retry_at=None,
                updated_at=func.now(),
            )
        )
        db.commit()

        if claim_result.rowcount != 1:
            logger.info("Skipping job %s (missing or not queued)", job_id)
            return "skipped"

        claimed = True
        job = db.get(Job, job_id)
        if job is None:
            return "skipped"

        logger.info("Job %s (%s) is now in progress", job.id, job.job_type)
        _safe_publish_event("job.started", job.id, {"job_type": job.job_type})

        worker_sim = get_active_simulation("background-job-worker")
        if worker_sim is not None and worker_sim.get("failure_type") == "crash":
            target_pod = (worker_sim.get("params") or {}).get("target_pod")
            if not target_pod or target_pod == WORKER_INSTANCE_ID:
                raise RuntimeError("Simulated background job worker crash")

        start_time = time.perf_counter()
        input_data = _parse_input_data(job.input_data)
        execution_result = execute_job(job, input_data, db)

        job.status = "completed"
        job.result = json.dumps(execution_result)
        job.error_message = None
        job.next_retry_at = None
        db.commit()

        BACKGROUND_JOB_DURATION_SECONDS.labels(job_type=job.job_type).observe(
            time.perf_counter() - start_time
        )
        BACKGROUND_JOBS_TOTAL.labels(job_type=job.job_type, status="completed").inc()
        logger.info("Job %s (%s) completed successfully", job.id, job.job_type)
        _safe_publish_event("job.completed", job.id, {"job_type": job.job_type})
        return "completed"

    except Exception as exc:
        db.rollback()
        if not claimed:
            raise

        job = db.get(Job, job_id)
        if job is None:
            return "skipped"

        job.retry_count += 1
        job.error_message = str(exc)[:2000]
        logger.error("Job %s (%s) failed: %s", job_id, job.job_type, exc)

        is_permanent = isinstance(exc, (NotImplementedError, ValueError, NonRetryableJobError))

        if not is_permanent and job.retry_count < job.max_retries:
            delay = 2 ** job.retry_count
            job.status = "queued"
            job.next_retry_at = datetime.now(timezone.utc) + timedelta(seconds=delay)
            db.commit()

            logger.warning(
                "Job %s scheduled for retry %s/%s after %s seconds",
                job.id,
                job.retry_count,
                job.max_retries,
                delay,
            )
            BACKGROUND_JOBS_TOTAL.labels(job_type=job.job_type, status="retry_scheduled").inc()
            _safe_publish_event(
                "job.retry_scheduled",
                job.id,
                {"job_type": job.job_type, "retry_count": job.retry_count},
            )
            return "retry_scheduled"

        job.status = "failed"
        job.next_retry_at = None
        db.commit()

        BACKGROUND_JOBS_TOTAL.labels(job_type=job.job_type, status="failed").inc()
        logger.error(
            "Job %s permanently failed after %s attempt(s)",
            job.id,
            job.retry_count,
        )
        _safe_publish_event(
            "job.failed",
            job.id,
            {"job_type": job.job_type, "retry_count": job.retry_count},
        )
        return "failed"

    finally:
        db.close()


def run_worker():
    bootstrap_servers = get_kafka_bootstrap_servers()

    while True:
        consumer = None
        try:
            consumer = KafkaConsumer(
                "background-jobs",
                bootstrap_servers=bootstrap_servers,
                group_id="background-job-workers",
                auto_offset_reset="earliest",
                enable_auto_commit=False,
                consumer_timeout_ms=5000,
                value_deserializer=lambda value: value.decode("utf-8"),
            )
            logger.info("Background job worker connected to Kafka at %s", bootstrap_servers)

            while True:
                worker_sim = get_active_simulation("background-job-worker")
                if worker_sim is not None and worker_sim.get("failure_type") == "pause":
                    logger.warning("Background job worker paused due to active failure simulation")
                    time.sleep(1)
                    continue

                if worker_sim is not None and worker_sim.get("failure_type") == "crash":
                    target_pod = (worker_sim.get("params") or {}).get("target_pod")
                    if not target_pod or target_pod == WORKER_INSTANCE_ID:
                        logger.error("Background job worker %s crashed due to active simulation; stopping heartbeats and polling", WORKER_INSTANCE_ID)
                        expire_worker_heartbeat("background-job-worker", instance_id=WORKER_INSTANCE_ID)
                        time.sleep(1)
                        continue

                kafka_sim = get_active_simulation("kafka")
                if kafka_sim is not None and kafka_sim.get("failure_type") == "interrupt_consumption":
                    logger.warning("Kafka consumption interrupted due to active failure simulation")
                    record_worker_heartbeat("background-job-worker", ttl_seconds=30, instance_id=WORKER_INSTANCE_ID)
                    time.sleep(1)
                    continue

                record_worker_heartbeat("background-job-worker", ttl_seconds=30, instance_id=WORKER_INSTANCE_ID)
                records = consumer.poll(timeout_ms=2000)
                # Re-check simulation after poll returns so an in-flight poll never consumes
                # backlog messages published immediately after interrupt_consumption starts.
                kafka_sim_after = get_active_simulation("kafka")
                if kafka_sim_after is not None and kafka_sim_after.get("failure_type") == "interrupt_consumption":
                    logger.warning("Kafka consumption interrupted after poll; leaving messages uncommitted")
                    time.sleep(1)
                    continue
                for _tp, messages in records.items():
                    for message in messages:
                        try:
                            payload = json.loads(message.value)
                            job_id = int(payload["job_id"])
                        except (ValueError, KeyError, TypeError):
                            logger.error("Discarding malformed Kafka message at offset %s", message.offset)
                            consumer.commit()
                            continue

                        try:
                            process_job(job_id)
                            consumer.commit()
                        except Exception:
                            logger.exception("Worker encountered an unexpected error processing job %s", job_id)
                            time.sleep(2)

        except Exception:
            logger.exception("Worker Kafka connection failed; retrying in 5 seconds")
            time.sleep(5)
        finally:
            if consumer is not None:
                try:
                    consumer.close()
                except Exception:
                    pass


if __name__ == "__main__":
    run_worker()

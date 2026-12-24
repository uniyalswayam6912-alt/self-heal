import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import httpx
from fastapi.testclient import TestClient

from backend.background_job_service.database import SessionLocal
from backend.background_job_service.main import app
from backend.background_job_service.models import Job
from backend.background_job_service.scheduler import enqueue_due_retries, recover_stale_jobs
from backend.background_job_service.worker import process_job
from backend.project_task_service.models import Project, Task
from tests.conftest import auth_headers


def _create_db_job(**kwargs) -> int:
    db = SessionLocal()
    try:
        job = Job(
            owner_id=kwargs.get("owner_id", 1),
            job_type=kwargs.get("job_type", "send_notification"),
            source_service=kwargs.get("source_service", "test"),
            status=kwargs.get("status", "queued"),
            input_data=json.dumps(kwargs["input_data"]) if "input_data" in kwargs and kwargs["input_data"] is not None else None,
            retry_count=kwargs.get("retry_count", 0),
            max_retries=kwargs.get("max_retries", 3),
            next_retry_at=kwargs.get("next_retry_at"),
        )
        db.add(job)
        db.commit()
        db.refresh(job)
        if "updated_at" in kwargs:
            job.updated_at = kwargs["updated_at"]
            db.commit()
        return job.id
    finally:
        db.close()


def test_jobs_api_auth_ownership_and_metrics_route():
    user_a = auth_headers(user_id=1, email="a@example.com")
    user_b = auth_headers(user_id=2, email="b@example.com")

    with (
        patch("backend.background_job_service.main.enqueue_job") as mock_enqueue,
        patch("backend.background_job_service.main.publish_job_event"),
        TestClient(app) as client,
    ):
        assert client.get("/jobs").status_code == 401
        assert client.get("/jobs/types").status_code == 200

        res = client.post(
            "/jobs",
            json={
                "job_type": "send_notification",
                "source_service": "project-task-service",
                "input_data": {"title": "Hi", "message": "Done"},
            },
            headers=user_a,
        )
        assert res.status_code == 201
        job_id = res.json()["id"]
        mock_enqueue.assert_called_once_with(job_id)

        # Metrics route must NOT collide with /jobs/{job_id}
        metrics = client.get("/jobs/metrics", headers=user_a)
        assert metrics.status_code == 200
        assert metrics.json()["total_jobs"] == 1
        assert metrics.json()["jobs_by_status"]["queued"] == 1

        # Ownership isolation
        assert client.get(f"/jobs/{job_id}", headers=user_b).status_code == 403
        assert client.get("/jobs/metrics", headers=user_b).json()["total_jobs"] == 0


def test_create_job_schedules_retry_if_kafka_down():
    user_a = auth_headers(user_id=1, email="a@example.com")
    with (
        patch("backend.background_job_service.main.enqueue_job", side_effect=RuntimeError("Kafka down")),
        TestClient(app) as client,
    ):
        res = client.post(
            "/jobs",
            json={"job_type": "send_notification", "source_service": "api", "input_data": {"title": "A", "message": "B"}},
            headers=user_a,
        )
    assert res.status_code == 201
    assert res.json()["status"] == "queued"
    assert res.json()["next_retry_at"] is not None


def test_worker_send_notification_handler_and_duplicate_skip():
    job_id = _create_db_job(
        owner_id=5,
        job_type="send_notification",
        input_data={"title": "Build Complete", "message": "OK", "recipient_email": "dev@example.com"},
    )

    with (
        patch("backend.background_job_service.handlers.publish_notification_event") as mock_notif,
        patch("backend.background_job_service.worker.publish_job_event") as mock_evt,
    ):
        outcome = process_job(job_id, session_factory=SessionLocal)
        assert outcome == "completed"
        mock_notif.assert_called_once()
        evt_arg = mock_notif.call_args.args[0]
        assert evt_arg["event_id"] == f"job-{job_id}"
        assert evt_arg["user_id"] == 5

        # Calling again skips already completed job
        assert process_job(job_id, session_factory=SessionLocal) == "skipped"
        assert mock_notif.call_count == 1
        assert any(c.args[0] == "job.completed" for c in mock_evt.call_args_list)


def test_worker_project_task_summary_handler():
    db = SessionLocal()
    try:
        proj = Project(owner_id=7, name="HealOps")
        db.add(proj)
        db.commit()
        db.refresh(proj)
        db.add_all([
            Task(title="T1", status="pending", project_id=proj.id),
            Task(title="T2", status="completed", project_id=proj.id),
            Task(title="T3", status="completed", project_id=proj.id),
        ])
        db.commit()
        pid = proj.id
    finally:
        db.close()

    job_id = _create_db_job(owner_id=7, job_type="project_task_summary", input_data={"project_id": pid})
    with patch("backend.background_job_service.worker.publish_job_event"):
        assert process_job(job_id, session_factory=SessionLocal) == "completed"

    db = SessionLocal()
    try:
        job = db.get(Job, job_id)
        result = json.loads(job.result)
        assert result["total_tasks"] == 3
        assert result["tasks_by_status"]["completed"] == 2
        assert result["tasks_by_status"]["pending"] == 1
    finally:
        db.close()


def test_worker_cleanup_old_jobs_handler():
    old_time = datetime.now(timezone.utc) - timedelta(days=45)
    old_completed_id = _create_db_job(owner_id=3, status="completed", updated_at=old_time)
    recent_completed_id = _create_db_job(owner_id=3, status="completed")
    cleanup_id = _create_db_job(
        owner_id=3,
        job_type="cleanup_old_jobs",
        input_data={"older_than_days": 30, "statuses": ["completed"]},
    )

    with patch("backend.background_job_service.worker.publish_job_event"):
        assert process_job(cleanup_id, session_factory=SessionLocal) == "completed"

    db = SessionLocal()
    try:
        assert db.get(Job, old_completed_id) is None
        assert db.get(Job, recent_completed_id) is not None
        assert json.loads(db.get(Job, cleanup_id).result)["deleted_count"] == 1
    finally:
        db.close()


def test_worker_integration_request_and_health_check_handlers():
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"ok": True}
    mock_client = MagicMock()
    mock_client.__enter__.return_value.request.return_value = mock_resp
    mock_client.__enter__.return_value.get.return_value = mock_resp

    job_id = _create_db_job(
        job_type="integration_request",
        input_data={"url": "https://example.org/status", "method": "GET"},
    )
    hc_job_id = _create_db_job(
        job_type="service_health_check",
        input_data={"services": ["auth", "jobs"]},
    )

    with (
        patch("backend.background_job_service.handlers.httpx.Client", return_value=mock_client),
        patch("backend.background_job_service.worker.publish_job_event"),
    ):
        assert process_job(job_id, session_factory=SessionLocal) == "completed"
        assert process_job(hc_job_id, session_factory=SessionLocal) == "completed"


def test_worker_retries_transient_error_then_permanently_fails():
    job_id = _create_db_job(
        job_type="integration_request",
        input_data={"url": "https://example.org/flaky", "method": "GET"},
        max_retries=2,
    )

    mock_client = MagicMock()
    mock_client.__enter__.return_value.request.side_effect = httpx.ConnectTimeout("timeout")

    with (
        patch("backend.background_job_service.handlers.httpx.Client", return_value=mock_client),
        patch("backend.background_job_service.worker.publish_job_event") as mock_evt,
    ):
        assert process_job(job_id, session_factory=SessionLocal) == "retry_scheduled"
        db = SessionLocal()
        j = db.get(Job, job_id)
        assert j.status == "queued"
        assert j.retry_count == 1
        assert j.next_retry_at is not None
        db.close()

        # Second failure hits max_retries=2 -> permanent failure
        assert process_job(job_id, session_factory=SessionLocal) == "failed"
        db = SessionLocal()
        j = db.get(Job, job_id)
        assert j.status == "failed"
        assert j.retry_count == 2
        assert j.next_retry_at is None
        db.close()
        assert any(c.args[0] == "job.failed" for c in mock_evt.call_args_list)


def test_worker_unknown_type_and_invalid_input_fail_without_retry():
    unknown_id = _create_db_job(job_type="does_not_exist", max_retries=3)
    bad_input_id = _create_db_job(job_type="send_notification", input_data={"title": ""})

    with patch("backend.background_job_service.worker.publish_job_event"):
        assert process_job(unknown_id, session_factory=SessionLocal) == "failed"
        assert process_job(bad_input_id, session_factory=SessionLocal) == "failed"

    db = SessionLocal()
    try:
        assert db.get(Job, unknown_id).retry_count == 1
        assert db.get(Job, unknown_id).status == "failed"
        assert db.get(Job, bad_input_id).status == "failed"
    finally:
        db.close()


def test_scheduler_enqueues_due_retries_and_recovers_stale_jobs():
    past = datetime.now(timezone.utc) - timedelta(seconds=10)
    retry_job_id = _create_db_job(status="queued", next_retry_at=past, retry_count=1)
    stale_job_id = _create_db_job(status="in_progress", updated_at=datetime.now(timezone.utc) - timedelta(seconds=600))

    with (
        patch("backend.background_job_service.scheduler.enqueue_job") as mock_enqueue,
        patch("backend.background_job_service.scheduler.publish_job_event"),
    ):
        assert enqueue_due_retries(session_factory=SessionLocal) == 1
        mock_enqueue.assert_called_once_with(retry_job_id, 1)

        assert recover_stale_jobs(session_factory=SessionLocal, timeout_seconds=300) == 1

    db = SessionLocal()
    try:
        assert db.get(Job, retry_job_id).next_retry_at is None
        stale = db.get(Job, stale_job_id)
        assert stale.status == "queued"
        assert stale.retry_count == 1
        assert stale.next_retry_at is not None
    finally:
        db.close()

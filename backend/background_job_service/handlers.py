import os
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import httpx
from sqlalchemy import delete, func, select, text
from sqlalchemy.orm import Session

from backend.background_job_service.messaging import publish_notification_event
from backend.background_job_service.models import Job
from backend.observability.metrics import (
    EXTERNAL_API_DURATION_SECONDS,
    EXTERNAL_API_FAILURES_TOTAL,
    EXTERNAL_API_REQUESTS_TOTAL,
)

SUPPORTED_JOB_TYPES: dict[str, str] = {
    "send_notification": "Publish a notification event (in-app and/or email) via Kafka notification-events",
    "integration_request": "Execute an outbound HTTP API request with validation and timeout handling",
    "project_task_summary": "Compute task status summary statistics for a project",
    "cleanup_old_jobs": "Delete old terminal background jobs older than a retention threshold",
    "service_health_check": "Check /health status and latency across existing Self-Heal services",
}

ALLOWED_HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}
ALLOWED_CLEANUP_STATUSES = {"completed", "failed", "cancelled"}

SERVICE_HEALTH_URLS = {
    "auth": os.getenv("AUTH_SERVICE_URL", "http://auth-service:8000").rstrip("/"),
    "projects": os.getenv("PROJECT_TASK_SERVICE_URL", "http://project-task-service:8000").rstrip("/"),
    "jobs": os.getenv("BACKGROUND_JOB_SERVICE_URL", "http://background-job-service:8000").rstrip("/"),
    "notifications": os.getenv("NOTIFICATION_SERVICE_URL", "http://notification-service:8000").rstrip("/"),
    "integrations": os.getenv("INTEGRATION_SERVICE_URL", "http://integration-service:8000").rstrip("/"),
}


class NonRetryableJobError(Exception):
    """Raised when retrying a job cannot fix the failure (e.g., invalid input or 4xx client error)."""


def _validate_http_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise NonRetryableJobError("URL must be a valid http or https URL")
    return url


def handle_send_notification(job: Job, input_data: dict, db: Session) -> dict:
    user_id = input_data.get("user_id")
    if user_id is None and job.owner_id is not None:
        user_id = job.owner_id

    if not isinstance(user_id, int) or isinstance(user_id, bool) or user_id <= 0:
        raise NonRetryableJobError("send_notification requires a positive integer 'user_id'")

    if job.owner_id is not None and user_id != job.owner_id:
        raise NonRetryableJobError("Cannot send notification for another user")

    title = input_data.get("title")
    message = input_data.get("message")
    recipient_email = input_data.get("recipient_email")

    if not isinstance(title, str) or not title.strip() or len(title) > 200:
        raise NonRetryableJobError("send_notification requires a non-empty 'title' (max 200 chars)")

    if not isinstance(message, str) or not message.strip():
        raise NonRetryableJobError("send_notification requires a non-empty 'message'")

    if recipient_email is not None:
        if not isinstance(recipient_email, str) or "@" not in recipient_email or len(recipient_email) > 320:
            raise NonRetryableJobError("recipient_email must be a valid email address")
        recipient_email = recipient_email.strip()

    event_id = str(input_data.get("event_id") or f"job-{job.id}")

    event = {
        "event_id": event_id,
        "user_id": user_id,
        "recipient_email": recipient_email,
        "title": title.strip(),
        "message": message.strip(),
    }

    publish_notification_event(event)

    return {
        "action": "send_notification",
        "event_id": event_id,
        "user_id": user_id,
        "email_requested": bool(recipient_email),
        "published_to": "notification-events",
    }


def handle_integration_request(job: Job, input_data: dict, db: Session) -> dict:
    raw_url = input_data.get("url")
    base_url = input_data.get("base_url")
    endpoint = input_data.get("endpoint", "")

    if raw_url:
        if not isinstance(raw_url, str):
            raise NonRetryableJobError("integration_request 'url' must be a string")
        target_url = _validate_http_url(raw_url.strip())
    elif base_url:
        if not isinstance(base_url, str):
            raise NonRetryableJobError("integration_request 'base_url' must be a string")
        if not isinstance(endpoint, str):
            raise NonRetryableJobError("integration_request 'endpoint' must be a string")
        combined = f"{base_url.strip().rstrip('/')}/{endpoint.strip().lstrip('/')}" if endpoint.strip() else base_url.strip()
        target_url = _validate_http_url(combined)
    else:
        raise NonRetryableJobError("integration_request requires 'url' or 'base_url'")

    method = str(input_data.get("method", "GET")).upper()
    if method not in ALLOWED_HTTP_METHODS:
        raise NonRetryableJobError(f"Unsupported HTTP method: {method}")

    headers = input_data.get("headers")
    if headers is not None and not isinstance(headers, dict):
        raise NonRetryableJobError("integration_request 'headers' must be an object")

    params = input_data.get("params")
    if params is not None and not isinstance(params, dict):
        raise NonRetryableJobError("integration_request 'params' must be an object")

    payload = input_data.get("payload")
    timeout = input_data.get("timeout", 10.0)
    try:
        timeout = float(timeout)
    except (TypeError, ValueError):
        raise NonRetryableJobError("integration_request 'timeout' must be a number")
    if timeout <= 0 or timeout > 60:
        raise NonRetryableJobError("integration_request 'timeout' must be between 0 and 60 seconds")

    start_time = time.perf_counter()
    try:
        with httpx.Client(timeout=timeout) as client:
            response = client.request(
                method=method,
                url=target_url,
                headers=headers,
                params=params,
                json=payload,
            )
    except httpx.TimeoutException:
        EXTERNAL_API_FAILURES_TOTAL.labels(
            service="background-job-worker", platform="external_http", reason="timeout"
        ).inc()
        raise
    except httpx.RequestError:
        EXTERNAL_API_FAILURES_TOTAL.labels(
            service="background-job-worker", platform="external_http", reason="connection_error"
        ).inc()
        raise

    duration_sec = time.perf_counter() - start_time
    response_time_ms = round(duration_sec * 1000, 2)
    is_success = 200 <= response.status_code < 400
    EXTERNAL_API_DURATION_SECONDS.labels(
        service="background-job-worker", platform="external_http"
    ).observe(duration_sec)
    EXTERNAL_API_REQUESTS_TOTAL.labels(
        service="background-job-worker",
        platform="external_http",
        method=method,
        status_code=str(response.status_code),
        success=str(is_success).lower(),
    ).inc()
    if not is_success:
        EXTERNAL_API_FAILURES_TOTAL.labels(
            service="background-job-worker",
            platform="external_http",
            reason=f"http_{response.status_code}",
        ).inc()

    if response.status_code in {408, 429} or response.status_code >= 500:
        raise RuntimeError(f"Transient HTTP error {response.status_code} from {method} {target_url}")

    if 400 <= response.status_code < 500:
        raise NonRetryableJobError(f"Non-retryable HTTP error {response.status_code} from {method} {target_url}")

    try:
        body_preview = response.json()
    except ValueError:
        body_preview = response.text[:1000]

    return {
        "action": "integration_request",
        "method": method,
        "url": target_url,
        "status_code": response.status_code,
        "response_time_ms": response_time_ms,
        "body": body_preview,
    }


def handle_project_task_summary(job: Job, input_data: dict, db: Session) -> dict:
    project_id = input_data.get("project_id")
    if not isinstance(project_id, int) or isinstance(project_id, bool) or project_id <= 0:
        raise NonRetryableJobError("project_task_summary requires a positive integer 'project_id'")

    project_row = db.execute(
        text("SELECT id, name, owner_id FROM projects WHERE id = :project_id"),
        {"project_id": project_id},
    ).mappings().first()

    if project_row is None:
        raise NonRetryableJobError(f"Project {project_id} not found")

    if job.owner_id is not None and project_row["owner_id"] != job.owner_id:
        raise NonRetryableJobError("You do not have access to this project")

    rows = db.execute(
        text(
            "SELECT status, COUNT(id) AS count "
            "FROM tasks WHERE project_id = :project_id "
            "GROUP BY status"
        ),
        {"project_id": project_id},
    ).all()

    tasks_by_status = {
        "pending": 0,
        "in_progress": 0,
        "completed": 0,
    }
    for task_status, count in rows:
        tasks_by_status[task_status] = int(count)

    return {
        "action": "project_task_summary",
        "project_id": int(project_row["id"]),
        "project_name": project_row["name"],
        "total_tasks": sum(tasks_by_status.values()),
        "tasks_by_status": tasks_by_status,
    }


def handle_cleanup_old_jobs(job: Job, input_data: dict, db: Session) -> dict:
    older_than_days = input_data.get("older_than_days", 30)
    if not isinstance(older_than_days, int) or isinstance(older_than_days, bool) or older_than_days < 1:
        raise NonRetryableJobError("cleanup_old_jobs 'older_than_days' must be an integer >= 1")

    statuses = input_data.get("statuses", ["completed", "cancelled"])
    if not isinstance(statuses, list) or not statuses:
        raise NonRetryableJobError("cleanup_old_jobs 'statuses' must be a non-empty list")

    invalid_statuses = set(statuses) - ALLOWED_CLEANUP_STATUSES
    if invalid_statuses:
        raise NonRetryableJobError(
            f"cleanup_old_jobs only allows terminal statuses {sorted(ALLOWED_CLEANUP_STATUSES)}"
        )

    cutoff = datetime.now(timezone.utc) - timedelta(days=older_than_days)
    stmt = delete(Job).where(
        Job.id != job.id,
        Job.status.in_(statuses),
        Job.updated_at < cutoff,
    )
    if job.owner_id is not None:
        stmt = stmt.where(Job.owner_id == job.owner_id)

    result = db.execute(stmt)
    return {
        "action": "cleanup_old_jobs",
        "deleted_count": int(result.rowcount or 0),
        "older_than_days": older_than_days,
        "statuses": statuses,
    }


def handle_service_health_check(job: Job, input_data: dict, db: Session) -> dict:
    requested_services = input_data.get("services")
    if requested_services is None:
        target_services = list(SERVICE_HEALTH_URLS.keys())
    else:
        if not isinstance(requested_services, list) or not requested_services:
            raise NonRetryableJobError("service_health_check 'services' must be a non-empty list")
        unknown = [s for s in requested_services if s not in SERVICE_HEALTH_URLS]
        if unknown:
            raise NonRetryableJobError(f"Unknown service(s) for health check: {unknown}")
        target_services = requested_services

    timeout = float(input_data.get("timeout", 5.0))
    if timeout <= 0 or timeout > 30:
        raise NonRetryableJobError("service_health_check 'timeout' must be between 0 and 30 seconds")

    results: dict[str, dict] = {}
    healthy_count = 0

    with httpx.Client(timeout=timeout) as client:
        for svc in target_services:
            url = f"{SERVICE_HEALTH_URLS[svc]}/health"
            start = time.perf_counter()
            try:
                resp = client.get(url)
                elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
                is_ok = resp.status_code == 200
                if is_ok:
                    healthy_count += 1
                results[svc] = {
                    "status": "healthy" if is_ok else "unhealthy",
                    "status_code": resp.status_code,
                    "response_time_ms": elapsed_ms,
                }
            except httpx.RequestError as exc:
                elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
                results[svc] = {
                    "status": "unreachable",
                    "status_code": None,
                    "response_time_ms": elapsed_ms,
                    "error": type(exc).__name__,
                }

    return {
        "action": "service_health_check",
        "healthy_count": healthy_count,
        "total_checked": len(target_services),
        "services": results,
    }


JOB_HANDLERS = {
    "send_notification": handle_send_notification,
    "integration_request": handle_integration_request,
    "project_task_summary": handle_project_task_summary,
    "cleanup_old_jobs": handle_cleanup_old_jobs,
    "service_health_check": handle_service_health_check,
}


def execute_job(job: Job, input_data: dict, db: Session) -> dict:
    handler = JOB_HANDLERS.get(job.job_type)
    if handler is None:
        raise NotImplementedError(
            f"No execution handler available for job type: {job.job_type}"
        )
    return handler(job, input_data, db)

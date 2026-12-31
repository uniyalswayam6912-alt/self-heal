from dataclasses import asdict, dataclass, field
from typing import Any

from backend.recovery_intelligence.evidence import OperationalEvidence


@dataclass(frozen=True)
class ApplicationOutcome:
    verified: bool
    status: str  # passed | failed | inconclusive
    checks: dict[str, bool] = field(default_factory=dict)
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def verify_application_outcome(
    evidence: OperationalEvidence,
    pod_ready: bool,
    pre_evidence: OperationalEvidence | None = None,
    max_error_rate: float = 0.05,
    max_p95_latency_seconds: float = 1.0,
    max_kafka_lag: float = 100.0,
    max_job_failure_rate: float = 0.05,
    max_queued_backlog: int = 50,
) -> ApplicationOutcome:
    """Verify actual application-level recovery, not just pod readiness."""
    checks: dict[str, bool] = {"pod_ready": bool(pod_ready)}
    failures: list[str] = []

    if not pod_ready:
        failures.append("pods_not_ready")

    m = evidence.metrics
    app = evidence.app_signals

    if "http_error_rate" in m:
        ok = float(m["http_error_rate"]) <= max_error_rate
        checks["http_error_rate_ok"] = ok
        if not ok:
            failures.append(f"http_error_rate={m['http_error_rate']}")

    if "p95_latency_seconds" in m:
        ok = float(m["p95_latency_seconds"]) <= max_p95_latency_seconds
        checks["p95_latency_ok"] = ok
        if not ok:
            failures.append(f"p95_latency_seconds={m['p95_latency_seconds']}")

    if "kafka_consumer_lag" in m:
        ok = float(m["kafka_consumer_lag"]) <= max_kafka_lag
        checks["kafka_lag_ok"] = ok
        if not ok:
            failures.append(f"kafka_consumer_lag={m['kafka_consumer_lag']}")

    if "job_failure_rate" in m:
        ok = float(m["job_failure_rate"]) <= max_job_failure_rate
        checks["job_failure_rate_ok"] = ok
        if not ok:
            failures.append(f"job_failure_rate={m['job_failure_rate']}")

    jobs_by_status = app.get("jobs_by_status") or {}
    if jobs_by_status:
        queued = int(jobs_by_status.get("queued", 0) or 0)
        ok = queued <= max_queued_backlog
        checks["job_backlog_ok"] = ok
        if not ok:
            failures.append(f"queued_jobs={queued}")

    if pre_evidence is not None:
        pre_jobs = (pre_evidence.app_signals or {}).get("jobs_by_status") or {}
        if pre_jobs and jobs_by_status:
            pre_completed = int(pre_jobs.get("completed", 0) or 0)
            post_completed = int(jobs_by_status.get("completed", 0) or 0)
            pre_failed = int(pre_jobs.get("failed", 0) or 0)
            post_failed = int(jobs_by_status.get("failed", 0) or 0)
            pre_queued = int(pre_jobs.get("queued", 0) or 0)

            no_new_failures = post_failed <= pre_failed
            checks["no_new_job_failures"] = no_new_failures
            if not no_new_failures:
                failures.append(f"job_failures_increased={pre_failed}->{post_failed}")

            if pre_queued > 0:
                progressed = post_completed > pre_completed
                checks["job_completion_progressed"] = progressed
                if not progressed:
                    failures.append(f"no_job_completion_progress={pre_completed}->{post_completed}")

    if "duplicate_notification_events" in app:
        dups = int(app["duplicate_notification_events"] or 0)
        ok = dups == 0
        checks["no_duplicate_processing"] = ok
        if not ok:
            failures.append(f"duplicate_notification_events={dups}")

    if "duplicate_job_executions" in app:
        dup_jobs = int(app["duplicate_job_executions"] or 0)
        ok = dup_jobs == 0
        checks["no_duplicate_job_executions"] = ok
        if not ok:
            failures.append(f"duplicate_job_executions={dup_jobs}")

    if "external_api_failure_rate" in m:
        ok = float(m["external_api_failure_rate"]) < 0.1
        checks["external_api_ok"] = ok
        if not ok:
            failures.append(f"external_api_failure_rate={m['external_api_failure_rate']}")

    if "integration_healthy" in app:
        ok = bool(app["integration_healthy"])
        checks["integration_health_ok"] = ok
        if not ok:
            failures.append("integration_unhealthy")

    if "worker_heartbeats_healthy" in app:
        ok = bool(app["worker_heartbeats_healthy"])
        checks["worker_heartbeat_ok"] = ok
        if not ok:
            failures.append("worker_heartbeats_unhealthy")

    if "canary_job_completed" in app:
        ok = bool(app["canary_job_completed"])
        checks["canary_job_completed"] = ok
        if not ok:
            failures.append("canary_job_not_completed")

    if not pod_ready or failures:
        return ApplicationOutcome(
            verified=False,
            status="failed",
            checks=checks,
            summary="Application recovery verification failed: " + ", ".join(failures),
        )

    if len(checks) <= 1:
        return ApplicationOutcome(
            verified=False,
            status="inconclusive",
            checks=checks,
            summary="Pods are ready, but no application-level telemetry was available to verify recovery.",
        )

    return ApplicationOutcome(
        verified=True,
        status="passed",
        checks=checks,
        summary="Pods ready and all available application-level recovery checks passed.",
    )

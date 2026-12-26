import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

ALLOWED_DEPLOYMENTS = {
    "api-gateway",
    "auth-service",
    "project-task-service",
    "background-job-service",
    "background-job-worker",
    "background-job-scheduler",
    "notification-service",
    "integration-service",
}

ALLOWED_ACTIONS = {
    "restart_deployment",
    "restart_pod",
    "scale_deployment",
}

# Mapping from failure_type to approved recovery action.
DEFAULT_ACTION_MAP = {
    "service_down": "restart_deployment",
    "service_unhealthy": "restart_deployment",
    "pod_crash": "restart_pod",
    "high_latency": "scale_deployment",
    "high_kafka_lag": "scale_deployment",
    "worker_unhealthy": "restart_deployment",
    "sim:http_500": "restart_deployment",
    "sim:http_503": "restart_deployment",
    "sim:crash": "restart_deployment",
    "sim:pause": "restart_deployment",
}


@dataclass(frozen=True)
class PolicyConfig:
    cooldown_seconds: int = int(os.getenv("RECOVERY_COOLDOWN_SECONDS", "60"))
    max_retries: int = int(os.getenv("RECOVERY_MAX_RETRIES", "3"))
    timeout_seconds: int = int(os.getenv("RECOVERY_TIMEOUT_SECONDS", "60"))
    min_replicas: int = int(os.getenv("RECOVERY_MIN_REPLICAS", "1"))
    max_replicas: int = int(os.getenv("RECOVERY_MAX_REPLICAS", "5"))


@dataclass(frozen=True)
class PolicyDecision:
    approved: bool
    reason: str
    action: str | None = None
    target_deployment: str | None = None


def select_recovery_action(failure_type: str) -> str | None:
    if failure_type in DEFAULT_ACTION_MAP:
        return DEFAULT_ACTION_MAP[failure_type]
    if failure_type.startswith("sim:"):
        return "restart_deployment"
    return None


def evaluate_policy(
    affected_service: str,
    action: str | None,
    attempt_count: int,
    last_attempt_at: datetime | None,
    requested_replicas: int | None = None,
    config: PolicyConfig | None = None,
    now: datetime | None = None,
) -> PolicyDecision:
    cfg = config or PolicyConfig()
    current_time = now or datetime.now(timezone.utc)

    if affected_service not in ALLOWED_DEPLOYMENTS:
        return PolicyDecision(
            approved=False,
            reason=f"Target '{affected_service}' is not in allowed recovery deployments",
        )

    if not action or action not in ALLOWED_ACTIONS:
        return PolicyDecision(
            approved=False,
            reason=f"Action '{action}' is not an approved recovery action",
        )

    if attempt_count >= cfg.max_retries:
        return PolicyDecision(
            approved=False,
            reason=f"Retry limit reached ({attempt_count}/{cfg.max_retries})",
        )

    if last_attempt_at is not None:
        if last_attempt_at.tzinfo is None:
            last_attempt_at = last_attempt_at.replace(tzinfo=timezone.utc)
        cooldown_until = last_attempt_at + timedelta(seconds=cfg.cooldown_seconds)
        if current_time < cooldown_until:
            remaining = int((cooldown_until - current_time).total_seconds())
            return PolicyDecision(
                approved=False,
                reason=f"Cooldown active ({remaining}s remaining)",
            )

    if action == "scale_deployment":
        if requested_replicas is None:
            return PolicyDecision(
                approved=False,
                reason="scale_deployment requires requested_replicas",
            )
        if requested_replicas < cfg.min_replicas or requested_replicas > cfg.max_replicas:
            return PolicyDecision(
                approved=False,
                reason=f"Requested replicas {requested_replicas} outside bounds [{cfg.min_replicas}, {cfg.max_replicas}]",
            )

    return PolicyDecision(
        approved=True,
        reason="Approved by recovery policy",
        action=action,
        target_deployment=affected_service,
    )

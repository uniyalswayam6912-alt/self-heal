"""Versioned deterministic risk policy keyed exclusively by (fault, action, target).

AI confidence NEVER determines or overrides risk level or autonomy eligibility.
Autonomy is fail-closed by default: AUTONOMY_ENABLED=false and AUTONOMOUS_ENABLED_PAIRS empty.
"""

import os
from dataclasses import dataclass

from backend.recovery_coordinator.policies import ALLOWED_DEPLOYMENTS

RISK_POLICY_VERSION = "1.0.0"

# Default autonomous pair when AUTONOMY_ENABLED=true and AUTONOMOUS_ENABLED_PAIRS is unset:
# ONLY restarting a specifically identified hung/crash-looping stateless worker pod is eligible by default.
DEFAULT_AUTONOMOUS_PAIRS: set[tuple[str, str, str]] = {
    ("worker_or_process_crash", "restart_pod", "background-job-worker"),
}

# Deterministic (fault, action, target) -> risk_level table.
# Any unlisted combination ALWAYS evaluates to "unlisted" -> escalate.
_APP_SERVICES_FOR_POD_RESTART = sorted(ALLOWED_DEPLOYMENTS)

RISK_POLICY_TABLE: dict[tuple[str, str, str], str] = {
    # Low risk: restart a single pod ONLY when other replicas are ready (checked by safety layer).
    **{(fault, "restart_pod", svc): "low"
       for svc in _APP_SERVICES_FOR_POD_RESTART
       for fault in ("pod_crash", "worker_or_process_crash", "single_pod_unhealthy")},

    # Medium risk: deployment rollout restart with rolling availability & healthy dependencies.
    **{(fault, "restart_deployment", svc): "medium"
       for svc in _APP_SERVICES_FOR_POD_RESTART
       for fault in ("worker_or_process_crash", "service_unhealthy", "service_down", "pod_crash")},

    # Medium risk: bounded scaling for stateless throughput / Kafka consumer backlog.
    **{("kafka_consumer_backlog", "scale_deployment", svc): "medium"
       for svc in ("background-job-worker", "notification-service", "api-gateway")},
    **{("high_latency", "scale_deployment", svc): "medium"
       for svc in ("api-gateway", "auth-service", "project-task-service")},
}

# Faults that MUST always escalate regardless of target or action.
ALWAYS_ESCALATE_FAULTS = {
    "database_saturation",
    "external_api_degradation",
    "false_recovery_persistent_app_failure",
    "insufficient_evidence",
}


@dataclass(frozen=True)
class RiskAssessment:
    policy_version: str
    fault: str
    action: str
    target: str
    risk_level: str  # low | medium | high | unlisted
    requires_escalation: bool
    autonomy_eligible: bool
    reason: str


def _parse_enabled_pairs(raw: str | None = None) -> set[tuple[str, str, str]]:
    text = raw if raw is not None else os.getenv("AUTONOMOUS_ENABLED_PAIRS", "")
    pairs: set[tuple[str, str, str]] = set()
    for item in text.split(","):
        cleaned = item.strip()
        if not cleaned:
            continue
        parts = [p.strip() for p in cleaned.split(":")]
        if len(parts) == 3 and all(parts):
            pairs.add((parts[0], parts[1], parts[2]))
    return pairs


def is_autonomy_globally_enabled() -> bool:
    return os.getenv("AUTONOMY_ENABLED", "false").strip().lower() == "true"


def get_enabled_autonomous_pairs(raw: str | None = None) -> set[tuple[str, str, str]]:
    """Returns explicitly enabled (fault, action, target) pairs; defaults to crashed stateless worker only when enabled."""
    env_val = raw if raw is not None else os.getenv("AUTONOMOUS_ENABLED_PAIRS")
    if env_val is None or not env_val.strip():
        return set(DEFAULT_AUTONOMOUS_PAIRS)
    return _parse_enabled_pairs(env_val)


def evaluate_risk_policy(
    fault: str,
    action: str,
    target: str,
    recommender_source: str = "llm",
    enabled_pairs: set[tuple[str, str, str]] | None = None,
    autonomy_enabled: bool | None = None,
    dependencies_healthy: bool = True,
) -> RiskAssessment:
    """Deterministically classify risk by (fault, action, target) only."""
    norm_fault = (fault or "").strip().lower()
    norm_action = (action or "").strip()
    norm_target = (target or "").strip()

    if norm_fault in ALWAYS_ESCALATE_FAULTS:
        return RiskAssessment(
            policy_version=RISK_POLICY_VERSION,
            fault=norm_fault,
            action=norm_action,
            target=norm_target,
            risk_level="high",
            requires_escalation=True,
            autonomy_eligible=False,
            reason=f"Fault '{norm_fault}' always requires human escalation.",
        )

    key = (norm_fault, norm_action, norm_target)
    risk_level = RISK_POLICY_TABLE.get(key)
    if risk_level is None:
        return RiskAssessment(
            policy_version=RISK_POLICY_VERSION,
            fault=norm_fault,
            action=norm_action,
            target=norm_target,
            risk_level="unlisted",
            requires_escalation=True,
            autonomy_eligible=False,
            reason=f"Combination ({norm_fault}, {norm_action}, {norm_target}) is unlisted in risk policy v{RISK_POLICY_VERSION}; escalating.",
        )

    global_on = is_autonomy_globally_enabled() if autonomy_enabled is None else autonomy_enabled
    pairs = get_enabled_autonomous_pairs() if enabled_pairs is None else enabled_pairs

    if not global_on:
        return RiskAssessment(
            policy_version=RISK_POLICY_VERSION,
            fault=norm_fault,
            action=norm_action,
            target=norm_target,
            risk_level=risk_level,
            requires_escalation=True,
            autonomy_eligible=False,
            reason="Autonomy is disabled globally (fail-closed default); escalating.",
        )

    if not dependencies_healthy:
        return RiskAssessment(
            policy_version=RISK_POLICY_VERSION,
            fault=norm_fault,
            action=norm_action,
            target=norm_target,
            risk_level=risk_level,
            requires_escalation=True,
            autonomy_eligible=False,
            reason="Dependencies (PostgreSQL/Redis/Kafka) are not healthy; autonomous execution blocked.",
        )

    if key not in pairs:
        return RiskAssessment(
            policy_version=RISK_POLICY_VERSION,
            fault=norm_fault,
            action=norm_action,
            target=norm_target,
            risk_level=risk_level,
            requires_escalation=True,
            autonomy_eligible=False,
            reason=f"Pair ({norm_fault}, {norm_action}, {norm_target}) is not in AUTONOMOUS_ENABLED_PAIRS; escalating.",
        )

    # Rules-based recovery without LLM is ONLY permitted for explicitly enabled LOW-risk pairs (worker restart_pod).
    if recommender_source in {"rule_based", "rule_fallback", "rule_baseline"} and risk_level != "low":
        return RiskAssessment(
            policy_version=RISK_POLICY_VERSION,
            fault=norm_fault,
            action=norm_action,
            target=norm_target,
            risk_level=risk_level,
            requires_escalation=True,
            autonomy_eligible=False,
            reason=f"Rule-based recovery cannot autonomously authorize '{risk_level}' risk actions; escalating.",
        )

    return RiskAssessment(
        policy_version=RISK_POLICY_VERSION,
        fault=norm_fault,
        action=norm_action,
        target=norm_target,
        risk_level=risk_level,
        requires_escalation=False,
        autonomy_eligible=True,
        reason=f"Eligible for autonomous execution under risk policy v{RISK_POLICY_VERSION} (risk={risk_level}).",
    )

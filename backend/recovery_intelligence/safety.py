from dataclasses import dataclass, field
from datetime import datetime, timezone

from backend.recovery_coordinator.policies import (
    ALLOWED_ACTIONS,
    ALLOWED_DEPLOYMENTS,
    PolicyConfig,
    evaluate_policy,
)
from backend.recovery_intelligence.evidence import OperationalEvidence
from backend.recovery_intelligence.recommender import (
    NON_EXECUTION_DECISIONS,
    RecoveryRecommendation,
)

# Targets the Coordinator RBAC Role allows (namespace-scoped, no infra db/redis/kafka).
RBAC_PERMITTED_DEPLOYMENTS = set(ALLOWED_DEPLOYMENTS)


@dataclass(frozen=True)
class SafetyAssessment:
    approved_for_execution: bool
    reasons: list[str] = field(default_factory=list)
    risks: list[str] = field(default_factory=list)
    is_decision_only: bool = False


def validate_recommendation(
    recommendation: RecoveryRecommendation,
    evidence: OperationalEvidence,
    attempt_count: int,
    last_attempt_at: datetime | None,
    config: PolicyConfig | None = None,
    current_evidence_fingerprint: str | None = None,
    incident_active: bool = True,
    now: datetime | None = None,
) -> SafetyAssessment:
    """Independent deterministic safety & policy gate. The LLM cannot override this."""
    cfg = config or PolicyConfig()
    reasons: list[str] = []
    risks: list[str] = []

    if not incident_active:
        reasons.append("Incident is no longer active (open/recovering).")
        return SafetyAssessment(approved_for_execution=False, reasons=reasons, risks=risks)

    if current_evidence_fingerprint and current_evidence_fingerprint != recommendation.evidence_fingerprint:
        reasons.append("Recommendation is stale: system evidence changed since recommendation was created.")
        return SafetyAssessment(approved_for_execution=False, reasons=reasons, risks=risks)

    action = recommendation.recommended_action

    if action in NON_EXECUTION_DECISIONS:
        reasons.append(f"'{action}' is a triage decision, not an executable recovery action.")
        if action == "escalate":
            risks.append("Human operator investigation required.")
        elif action == "unknown":
            risks.append("Insufficient confidence or evidence for automated remediation.")
        return SafetyAssessment(
            approved_for_execution=False,
            reasons=reasons,
            risks=risks,
            is_decision_only=True,
        )

    if action not in ALLOWED_ACTIONS:
        reasons.append(f"Unsupported or disallowed action '{action}'.")
        return SafetyAssessment(approved_for_execution=False, reasons=reasons, risks=risks)

    if recommendation.target_service not in RBAC_PERMITTED_DEPLOYMENTS:
        reasons.append(f"Target '{recommendation.target_service}' is outside RBAC-permitted deployments.")
        risks.append("Infrastructure targets (db, redis, kafka) must not be modified by automated recovery.")
        return SafetyAssessment(approved_for_execution=False, reasons=reasons, risks=risks)

    # Check K8s replica and rolling availability constraints before calling Coordinator policy.
    current_replicas = evidence.k8s_state.get("replicas")
    ready_replicas = evidence.k8s_state.get("ready_replicas")

    if action == "restart_pod":
        if recommendation.target_service == "background-job-worker":
            hb = (evidence.app_signals or {}).get("worker_heartbeats") or {}
            healthy_workers = hb.get("healthy_workers") or []
            if not isinstance(healthy_workers, list) or not healthy_workers:
                reasons.append(
                    "Low-risk worker restart_pod requires at least one confirmed healthy remaining worker heartbeat."
                )
        elif current_replicas is not None and ready_replicas is not None:
            if int(current_replicas) < 2 or int(ready_replicas) < 1:
                reasons.append(
                    f"Low-risk restart_pod requires at least 2 replicas with >=1 healthy replica remaining (got {ready_replicas}/{current_replicas})."
                )
        else:
            hb = (evidence.app_signals or {}).get("worker_heartbeats") or {}
            healthy_workers = hb.get("healthy_workers") or []
            if len(healthy_workers) < 1:
                reasons.append(
                    "Low-risk restart_pod requires at least one confirmed healthy remaining worker replica."
                )

    if action == "scale_deployment":
        if recommendation.requested_replicas is None:
            reasons.append("scale_deployment requires an explicit requested_replicas integer.")
        elif current_replicas is not None and recommendation.requested_replicas <= current_replicas:
            reasons.append(
                f"Requested replicas ({recommendation.requested_replicas}) does not scale up from current ({current_replicas})."
            )
        elif current_replicas is not None and current_replicas >= cfg.max_replicas:
            reasons.append(f"Deployment is already at max_replicas ({current_replicas}/{cfg.max_replicas}).")

        mem_mb = float(evidence.metrics.get("memory_rss_mb", 0) or 0)
        cpu_pct = float(evidence.metrics.get("cpu_percent", 0) or 0)
        if mem_mb > 1024:
            risks.append(f"High memory footprint ({mem_mb:.0f} MiB); scaling adds node memory pressure.")
        if cpu_pct > 90:
            risks.append(f"High CPU usage ({cpu_pct:.1f}%); monitor cluster capacity after scaling.")

    # Negative-effect guards based on telemetry.
    db_conns = float(evidence.app_signals.get("db_connections_pct", 0) or 0)
    if db_conns >= 85 and action in {"restart_deployment", "scale_deployment"}:
        reasons.append(
            f"Blocked {action} while DB connection utilization is {db_conns:.0f}% (risk of reconnect storm/amplified saturation)."
        )
        risks.append("Restarting or scaling app pods can exhaust database connections further.")

    ext_fail = float(evidence.metrics.get("external_api_failure_rate", 0) or 0)
    if ext_fail >= 0.2 and action == "restart_deployment" and recommendation.target_service == "integration-service":
        risks.append("Elevated external API failure rate suggests an upstream outage; restarting may not restore service.")

    if action == "restart_deployment":
        risks.append("Rollout restart may briefly drop in-flight requests.")
    elif action == "restart_pod":
        risks.append("Deleting a pod terminates in-flight requests on that pod.")

    # Re-use authoritative Phase 4 Coordinator policy checks.
    policy_decision = evaluate_policy(
        affected_service=recommendation.target_service,
        action=action,
        attempt_count=attempt_count,
        last_attempt_at=last_attempt_at,
        requested_replicas=recommendation.requested_replicas,
        config=cfg,
        now=now or datetime.now(timezone.utc),
    )
    if not policy_decision.approved:
        reasons.append(f"Coordinator policy rejected: {policy_decision.reason}")

    approved = len(reasons) == 0
    if approved:
        reasons.append("Passed deterministic safety, RBAC, resource, freshness, and Coordinator policy checks.")

    return SafetyAssessment(
        approved_for_execution=approved,
        reasons=reasons,
        risks=risks,
        is_decision_only=False,
    )

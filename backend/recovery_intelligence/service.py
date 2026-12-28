import json
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select

from backend.observability.incidents import (
    IncidentRecord,
    RecoveryDecisionRecord,
    RecoveryHistory,
)
from backend.recovery_coordinator.policies import PolicyConfig
from backend.recovery_intelligence.evidence import collect_incident_evidence
from backend.recovery_intelligence.recommender import (
    LLMRecommender,
    RecoveryRecommendation,
)
from backend.recovery_intelligence.safety import validate_recommendation
from backend.recovery_intelligence.verifier import verify_application_outcome


def _get_recent_attempt_state(db, service_name: str, cfg: PolicyConfig) -> tuple[int, datetime | None]:
    window_cutoff = datetime.now(timezone.utc) - timedelta(
        seconds=max(cfg.cooldown_seconds * max(cfg.max_retries, 1), 300)
    )
    histories = db.scalars(
        select(RecoveryHistory)
        .join(IncidentRecord, RecoveryHistory.incident_id == IncidentRecord.id)
        .where(
            IncidentRecord.affected_service == service_name,
            RecoveryHistory.started_at >= window_cutoff,
        )
        .order_by(RecoveryHistory.started_at.desc())
    ).all()
    return len(histories), (histories[0].started_at if histories else None)


def recommend_for_incident(
    incident_id: int,
    session_factory,
    recommender: LLMRecommender | None = None,
    k8s_client=None,
    policy_config: PolicyConfig | None = None,
    prometheus_url: str | None = None,
    logs: list[str] | None = None,
    metrics_override: dict[str, Any] | None = None,
    k8s_state_override: dict[str, Any] | None = None,
    app_signals_override: dict[str, Any] | None = None,
    allow_rule_fallback: bool = True,
) -> RecoveryDecisionRecord:
    cfg = policy_config or PolicyConfig()
    rec_engine = recommender or LLMRecommender()

    evidence = collect_incident_evidence(
        incident_id=incident_id,
        session_factory=session_factory,
        k8s_client=k8s_client,
        prometheus_url=prometheus_url,
        logs=logs,
        metrics_override=metrics_override,
        k8s_state_override=k8s_state_override,
        app_signals_override=app_signals_override,
        cooldown_seconds=cfg.cooldown_seconds,
        max_retries=cfg.max_retries,
    )

    recommendation = rec_engine.recommend(evidence, allow_rule_fallback=allow_rule_fallback)

    db = session_factory()
    try:
        incident = db.get(IncidentRecord, incident_id)
        active = incident is not None and incident.status in {"open", "recovering"}
        attempt_count, last_attempt_at = _get_recent_attempt_state(db, evidence.affected_service, cfg)

        safety = validate_recommendation(
            recommendation=recommendation,
            evidence=evidence,
            attempt_count=attempt_count,
            last_attempt_at=last_attempt_at,
            config=cfg,
            current_evidence_fingerprint=evidence.evidence_fingerprint(),
            incident_active=active,
        )

        record = RecoveryDecisionRecord(
            incident_id=incident_id,
            recommender_source=recommendation.recommender_source,
            model_name=recommendation.model_name,
            evidence_json=json.dumps(evidence.to_sanitized_dict(), default=str),
            evidence_fingerprint=evidence.evidence_fingerprint(),
            diagnosed_root_cause=recommendation.diagnosed_root_cause,
            recommended_action=recommendation.recommended_action,
            target_service=recommendation.target_service,
            requested_replicas=recommendation.requested_replicas,
            confidence=recommendation.confidence,
            reasoning=recommendation.reasoning,
            supporting_evidence_json=json.dumps(recommendation.supporting_evidence),
            recommendation_fingerprint=recommendation.fingerprint(incident_id),
            safety_approved=safety.approved_for_execution,
            safety_reasons_json=json.dumps(safety.reasons),
            risks_json=json.dumps(safety.risks),
            approval_status="pending",
            execution_status="not_executed",
        )
        db.add(record)
        db.commit()
        db.refresh(record)
        return record
    finally:
        db.close()


def approve_decision(
    decision_id: int,
    approved_by: str,
    expected_fingerprint: str,
    session_factory,
) -> RecoveryDecisionRecord:
    """Explicit human approval bound to the exact recommendation fingerprint."""
    actor = approved_by.strip()
    if not actor:
        raise ValueError("approved_by must be non-empty")

    db = session_factory()
    try:
        record = db.get(RecoveryDecisionRecord, decision_id)
        if record is None:
            raise ValueError(f"Decision {decision_id} not found")
        if record.recommendation_fingerprint != expected_fingerprint:
            raise ValueError(
                "Approval fingerprint mismatch: recommendation has changed and requires fresh approval."
            )
        if not record.safety_approved:
            raise ValueError(
                "Cannot approve a recommendation that did not pass independent safety validation."
            )
        if record.execution_status != "not_executed":
            raise ValueError(f"Decision {decision_id} has already been processed ({record.execution_status}).")

        record.approval_status = "approved"
        record.approved_by = actor
        record.approved_at = datetime.now(timezone.utc)
        record.approved_fingerprint = expected_fingerprint
        db.commit()
        db.refresh(record)
        return record
    finally:
        db.close()


def execute_approved_decision(
    decision_id: int,
    session_factory,
    coordinator,
    prometheus_url: str | None = None,
    logs: list[str] | None = None,
    metrics_override: dict[str, Any] | None = None,
    k8s_state_override: dict[str, Any] | None = None,
    app_signals_override: dict[str, Any] | None = None,
    post_metrics_override: dict[str, Any] | None = None,
    post_k8s_state_override: dict[str, Any] | None = None,
    post_app_signals_override: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Revalidate immediately before execution and delegate solely to RecoveryCoordinator."""
    cfg = coordinator.policy_config

    db = session_factory()
    try:
        record = db.get(RecoveryDecisionRecord, decision_id)
        if record is None:
            raise ValueError(f"Decision {decision_id} not found")

        if record.approval_status != "approved" or not record.approved_fingerprint:
            return {"decision_id": decision_id, "status": "denied", "reason": "Explicit human approval is required."}

        if record.approved_fingerprint != record.recommendation_fingerprint:
            return {"decision_id": decision_id, "status": "denied", "reason": "Approval does not match current recommendation fingerprint."}

        if record.execution_status != "not_executed":
            return {"decision_id": decision_id, "status": "skipped", "reason": f"Already {record.execution_status}."}

        incident = db.get(IncidentRecord, record.incident_id)
        incident_active = incident is not None and incident.status in {"open", "recovering"}
        attempt_count, last_attempt_at = _get_recent_attempt_state(db, record.target_service, cfg)

        rec = RecoveryRecommendation(
            diagnosed_root_cause=record.diagnosed_root_cause,
            recommended_action=record.recommended_action,
            target_service=record.target_service,
            requested_replicas=record.requested_replicas,
            confidence=record.confidence,
            reasoning=record.reasoning,
            supporting_evidence=json.loads(record.supporting_evidence_json or "[]"),
            recommender_source=record.recommender_source,
            model_name=record.model_name,
            evidence_fingerprint=record.evidence_fingerprint,
        )
        incident_id = record.incident_id
    finally:
        db.close()

    # Re-collect fresh operational evidence right before execution to reject stale recommendations.
    fresh_evidence = collect_incident_evidence(
        incident_id=incident_id,
        session_factory=session_factory,
        k8s_client=coordinator.k8s_client,
        prometheus_url=prometheus_url,
        logs=logs,
        metrics_override=metrics_override,
        k8s_state_override=k8s_state_override,
        app_signals_override=app_signals_override,
        cooldown_seconds=cfg.cooldown_seconds,
        max_retries=cfg.max_retries,
    )

    revalidation = validate_recommendation(
        recommendation=rec,
        evidence=fresh_evidence,
        attempt_count=attempt_count,
        last_attempt_at=last_attempt_at,
        config=cfg,
        current_evidence_fingerprint=fresh_evidence.evidence_fingerprint(),
        incident_active=incident_active,
    )

    if not revalidation.approved_for_execution:
        db = session_factory()
        try:
            r = db.get(RecoveryDecisionRecord, decision_id)
            r.safety_approved = False
            r.safety_reasons_json = json.dumps(revalidation.reasons)
            r.execution_status = "rejected_revalidation"
            db.commit()
        finally:
            db.close()
        return {
            "decision_id": decision_id,
            "status": "rejected",
            "reasons": revalidation.reasons,
        }

    # Sole execution authority: existing RecoveryCoordinator.
    coord_result = coordinator.process_incident(
        incident_id,
        approved_action=rec.recommended_action,
        approved_replicas=rec.requested_replicas,
        decision_id=decision_id,
        approved_fingerprint=rec.fingerprint(incident_id),
    )

    pod_ready = coord_result.get("outcome") == "success" and coord_result.get("verification_status") == "passed"

    post_evidence = collect_incident_evidence(
        incident_id=incident_id,
        session_factory=session_factory,
        k8s_client=coordinator.k8s_client,
        prometheus_url=prometheus_url,
        logs=logs,
        metrics_override=post_metrics_override,
        k8s_state_override=post_k8s_state_override,
        app_signals_override=post_app_signals_override,
        cooldown_seconds=cfg.cooldown_seconds,
        max_retries=cfg.max_retries,
    )
    app_outcome = verify_application_outcome(post_evidence, pod_ready=pod_ready, pre_evidence=fresh_evidence)

    db = session_factory()
    try:
        r = db.get(RecoveryDecisionRecord, decision_id)
        latest_hist = db.scalar(
            select(RecoveryHistory)
            .where(RecoveryHistory.incident_id == incident_id)
            .order_by(RecoveryHistory.id.desc())
        )
        if latest_hist is not None:
            r.recovery_history_id = latest_hist.id
        r.execution_status = coord_result.get("outcome") or coord_result.get("status", "unknown")
        r.app_verification_status = app_outcome.status
        r.app_verification_json = json.dumps(app_outcome.to_dict())
        r.outcome_verified = app_outcome.verified

        # If pods came up ready but app-level outcome failed (false recovery), reopen incident & mark history failed.
        if pod_ready and not app_outcome.verified and app_outcome.status == "failed":
            inc = db.get(IncidentRecord, incident_id)
            if inc is not None:
                inc.status = "open"
                inc.resolved_at = None
            if latest_hist is not None:
                latest_hist.verification_status = "failed"
                latest_hist.details = app_outcome.summary
        db.commit()
    finally:
        db.close()

    return {
        "decision_id": decision_id,
        "coordinator_result": coord_result,
        "app_verification": app_outcome.to_dict(),
    }

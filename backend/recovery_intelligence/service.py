import json
import os
import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, select

from backend.observability.incidents import (
    AnomalyFinding,
    AutonomyPolicyRecord,
    IncidentRecord,
    RecoveryDecisionRecord,
    RecoveryHistory,
)
from backend.observability.story_events import emit_story_event
from backend.recovery_coordinator.policies import PolicyConfig
from backend.recovery_intelligence.anomaly import (
    RuleAnomalyDetector,
    get_trained_anomaly_detector,
)
from backend.recovery_intelligence.escalation import create_escalation
from backend.recovery_intelligence.evidence import collect_incident_evidence
from backend.recovery_intelligence.recommender import (
    LLMRecommender,
    RecoveryRecommendation,
)
from backend.recovery_intelligence.risk_policy import evaluate_risk_policy
from backend.recovery_intelligence.safeguards import (
    is_kill_switch_active,
    issue_authorization,
    record_circuit_breaker_outcome,
)
from backend.recovery_intelligence.safety import validate_recommendation
from backend.recovery_intelligence.verifier import verify_application_outcome


def _get_recent_attempt_state(
    db, service_name: str, incident_id: int
) -> tuple[int, datetime | None]:
    incident_attempt_count = db.scalar(
        select(func.count(RecoveryHistory.id)).where(RecoveryHistory.incident_id == incident_id)
    ) or 0
    last_target_attempt = db.scalar(
        select(RecoveryHistory)
        .join(IncidentRecord, RecoveryHistory.incident_id == IncidentRecord.id)
        .where(
            IncidentRecord.affected_service == service_name,
        )
        .order_by(RecoveryHistory.started_at.desc())
        .limit(1)
    )
    return int(incident_attempt_count), (last_target_attempt.started_at if last_target_attempt else None)


def _verify_worker_canary_job(session_factory, timeout_seconds: float = 65.0) -> dict[str, Any] | None:
    """Submit a real canary service_health_check job via PostgreSQL + Kafka and verify completion without retries/duplicates."""
    from kafka import KafkaProducer
    from sqlalchemy import text

    bootstrap = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "").strip()
    if not bootstrap:
        return None

    db = session_factory()
    job_id = None
    try:
        res = db.execute(
            text(
                "INSERT INTO jobs (job_type, source_service, status, input_data, retry_count, max_retries) "
                "VALUES ('service_health_check', 'recovery-verifier', 'queued', '{}', 0, 1) RETURNING id"
            )
        )
        job_id = res.scalar()
        db.commit()
    except Exception:
        db.rollback()
        return None
    finally:
        db.close()

    if job_id is None:
        return None

    try:
        producer = KafkaProducer(
            bootstrap_servers=[s.strip() for s in bootstrap.split(",") if s.strip()],
            value_serializer=lambda v: json.dumps(v).encode("utf-8"),
            request_timeout_ms=3000,
        )
        producer.send("background-jobs", {"event_type": "job.created", "job_id": int(job_id), "job_type": "service_health_check"}).get(timeout=5)
        producer.close()
    except Exception:
        return None

    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        db_poll = session_factory()
        try:
            row = db_poll.execute(
                text("SELECT status, retry_count FROM jobs WHERE id = :jid"),
                {"jid": int(job_id)},
            ).first()
            if row is not None:
                st, retries = row[0], int(row[1] or 0)
                if st == "completed":
                    return {"canary_job_completed": True, "duplicate_job_executions": 0 if retries == 0 else retries}
                if st == "failed":
                    return {"canary_job_completed": False}
        finally:
            db_poll.close()
        time.sleep(1.0)
    return {"canary_job_completed": False}


def _get_incident_failed_attempts(db, incident_id: int) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(RecoveryHistory)
        .where(RecoveryHistory.incident_id == incident_id)
        .order_by(RecoveryHistory.id.asc())
    ).all()
    return [
        {
            "action": r.recovery_action,
            "attempt": r.attempt_number,
            "outcome": r.outcome,
            "verification_status": r.verification_status,
            "details": r.details,
        }
        for r in rows
    ]


def _incident_active_for_recovery(db, incident: IncidentRecord) -> bool:
    """Treat a fresh claimed Lab incident as actionable after simulation expiry.

    Fault expiry can briefly leave a simulated incident marked resolved while the
    Coordinator is still diagnosing it. That state is not recovery verification.
    Only repair it while a live Coordinator claim exists and no verified recovery
    has been recorded; stale, unclaimed, and verified incidents remain closed.
    """
    if incident.status in {"open", "recovering"}:
        return True
    if incident.status != "resolved" or not incident.processing_claim_owner:
        return False

    now = datetime.now(timezone.utc)
    claimed_at = incident.processing_claimed_at
    detected_at = incident.detected_at
    if claimed_at is None or detected_at is None:
        return False
    if claimed_at.tzinfo is None:
        claimed_at = claimed_at.replace(tzinfo=timezone.utc)
    if detected_at.tzinfo is None:
        detected_at = detected_at.replace(tzinfo=timezone.utc)
    lease_seconds = max(1, int(os.getenv("RECOVERY_CLAIM_LEASE_SECONDS", "120")))
    max_age = max(0, int(os.getenv("EVIDENCE_MAX_AGE_SECONDS", "120")))
    if not timedelta(0) <= now - claimed_at <= timedelta(seconds=lease_seconds):
        return False
    if not timedelta(0) <= now - detected_at <= timedelta(seconds=max_age):
        return False
    try:
        metadata = json.loads(incident.description or "{}")
    except (TypeError, ValueError):
        return False
    if not isinstance(metadata, dict) or metadata.get("simulated") is not True:
        return False

    verified = db.scalar(
        select(RecoveryDecisionRecord.id).where(
            RecoveryDecisionRecord.incident_id == incident.id,
            RecoveryDecisionRecord.outcome_verified.is_(True),
        )
    )
    if verified is not None:
        return False

    incident.status = "open"
    incident.resolved_at = None
    db.commit()
    return True


def _fresh_worker_evidence_has_no_degradation(decision: RecoveryDecisionRecord) -> bool:
    """Require current independent worker signals before treating no_action as terminal triage."""
    if (
        decision.diagnosed_root_cause != "no_active_degradation"
        or decision.recommended_action != "no_action"
        or decision.target_service != "background-job-worker"
    ):
        return False
    try:
        evidence = json.loads(decision.evidence_json or "{}")
        metrics = evidence.get("metrics") or {}
        k8s = evidence.get("k8s_state") or {}
        app = evidence.get("app_signals") or {}
        heartbeat = app.get("worker_heartbeats") or {}
        replicas = int(k8s.get("replicas") or 0)
        ready = int(k8s.get("ready_replicas") or 0)
        return (
            replicas > 0
            and ready >= replicas
            and heartbeat.get("status") == "healthy"
            and bool(heartbeat.get("healthy_workers"))
            and not heartbeat.get("stale_workers")
            and app.get("worker_heartbeats_healthy") is True
            and float(metrics.get("job_failure_rate", 0) or 0) < 0.01
            and float(metrics.get("http_error_rate", 0) or 0) < 0.01
            and float(metrics.get("kafka_consumer_lag", 0) or 0) < 10
        )
    except (AttributeError, TypeError, ValueError):
        return False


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

    ev_fp = evidence.evidence_fingerprint()
    db_check = session_factory()
    try:
        existing_dec = db_check.scalar(
            select(RecoveryDecisionRecord)
            .where(
                RecoveryDecisionRecord.incident_id == incident_id,
                RecoveryDecisionRecord.evidence_fingerprint == ev_fp,
                RecoveryDecisionRecord.execution_status == "not_executed",
                RecoveryDecisionRecord.approval_status == "pending",
            )
            .order_by(RecoveryDecisionRecord.id.desc())
        )
        if existing_dec is not None:
            return existing_dec
    finally:
        db_check.close()

    ml_pred = None
    rule_pred = None
    chosen_pred = None
    try:
        ml_pred = get_trained_anomaly_detector().predict(
            evidence.metrics,
            evidence.k8s_state,
            evidence.app_signals,
        )
        rule_pred = RuleAnomalyDetector().predict(
            evidence.metrics,
            evidence.k8s_state,
            evidence.app_signals,
            service_name=evidence.affected_service,
        )
        if ml_pred is not None and ml_pred.is_anomaly:
            chosen_pred = ml_pred
        elif rule_pred is not None and rule_pred.is_anomaly:
            chosen_pred = rule_pred
        else:
            chosen_pred = ml_pred if ml_pred is not None else rule_pred
        evidence = replace(
            evidence,
            ml_findings={
                "ml_detector": {
                    "is_anomaly": ml_pred.is_anomaly,
                    "score": ml_pred.score,
                    "anomaly_type": ml_pred.anomaly_type,
                },
                "rule_baseline": {
                    "is_anomaly": rule_pred.is_anomaly,
                    "score": rule_pred.score,
                    "anomaly_type": rule_pred.anomaly_type,
                },
            },
        )
    except Exception:
        chosen_pred = None

    recommendation = rec_engine.recommend(evidence, allow_rule_fallback=allow_rule_fallback)

    db = session_factory()
    try:
        incident = db.get(IncidentRecord, incident_id)
        active = incident is not None and _incident_active_for_recovery(db, incident)
        tenant_id = incident.tenant_id if incident is not None else None
        attempt_count, last_attempt_at = _get_recent_attempt_state(
            db, evidence.affected_service, incident_id
        )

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
            tenant_id=tenant_id,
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

        if chosen_pred is not None:
            try:
                snap = dict(evidence.metrics or {})
                hb = (evidence.app_signals or {}).get("worker_heartbeats")
                if isinstance(hb, dict) and hb:
                    snap["worker_heartbeats"] = {
                        "status": hb.get("status"),
                        "healthy_count": len(hb.get("healthy_workers") or []),
                        "stale_count": len(hb.get("stale_workers") or []),
                    }
                dup = db.scalar(
                    select(AnomalyFinding).where(
                        AnomalyFinding.incident_id == incident_id,
                        AnomalyFinding.detector_source == chosen_pred.detector_source,
                        AnomalyFinding.anomaly_type == chosen_pred.anomaly_type,
                        AnomalyFinding.anomaly_score == chosen_pred.score,
                    )
                )
                if dup is None:
                    db.add(
                        AnomalyFinding(
                            tenant_id=tenant_id or "default",
                            affected_service=evidence.affected_service,
                            detector_source=chosen_pred.detector_source,
                            anomaly_score=chosen_pred.score,
                            is_anomaly=chosen_pred.is_anomaly,
                            anomaly_type=chosen_pred.anomaly_type,
                            metrics_json=json.dumps(snap, default=str),
                            detection_latency_ms=chosen_pred.detection_latency_ms,
                            incident_id=incident_id,
                        )
                    )
                    db.commit()
            except Exception:
                db.rollback()

        db.refresh(record)
        emit_story_event(
            session_factory,
            tenant_id=tenant_id,
            incident_id=incident_id,
            node=evidence.affected_service,
            event_type="evidence",
            status="collected",
            source="system",
            detail=f"Evidence collected for incident #{incident_id} ({evidence.failure_signal})",
        )
        if chosen_pred is not None:
            emit_story_event(
                session_factory,
                tenant_id=tenant_id,
                incident_id=incident_id,
                node=evidence.affected_service,
                event_type="detected",
                status="anomaly" if chosen_pred.is_anomaly else "normal",
                source=chosen_pred.detector_source,
                detail=f"{chosen_pred.detector_source}: {chosen_pred.anomaly_type} (score={chosen_pred.score:.3f})",
            )
        emit_story_event(
            session_factory,
            tenant_id=tenant_id,
            incident_id=incident_id,
            node=recommendation.target_service,
            event_type="diagnosis",
            status=recommendation.recommended_action,
            source=recommendation.recommender_source,
            detail=f"{recommendation.diagnosed_root_cause} -> {recommendation.recommended_action} (confidence={recommendation.confidence:.2f})",
        )
        emit_story_event(
            session_factory,
            tenant_id=tenant_id,
            incident_id=incident_id,
            node=recommendation.target_service,
            event_type="safety",
            status="approved" if safety.approved_for_execution else "rejected",
            source="system",
            detail=("; ".join(safety.reasons) if safety.reasons else "Deterministic safety checks passed"),
        )
        return record
    finally:
        db.close()


def approve_decision(
    decision_id: int,
    approved_by: str,
    expected_fingerprint: str,
    session_factory,
    policy_config: PolicyConfig | None = None,
) -> tuple[RecoveryDecisionRecord, str]:
    """Explicit human approval that ALSO passes deterministic safety and issues a single-use authorization token.

    Returns (updated_decision_record, raw_authorization_token).
    """
    actor = approved_by.strip()
    if not actor:
        raise ValueError("approved_by must be non-empty")

    cfg = policy_config or PolicyConfig()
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

        risk = evaluate_risk_policy(
            fault=record.diagnosed_root_cause,
            action=record.recommended_action,
            target=record.target_service,
            recommender_source=record.recommender_source,
            enabled_pairs=set(),
            autonomy_enabled=False,
        )

        record.approval_status = "approved"
        record.approved_by = f"human:{actor}"
        record.approved_at = datetime.now(timezone.utc)
        record.approved_fingerprint = expected_fingerprint
        db.commit()
        db.refresh(record)

        issued = issue_authorization(
            db=db,
            decision_id=record.id,
            incident_id=record.incident_id,
            action=record.recommended_action,
            target_service=record.target_service,
            requested_replicas=record.requested_replicas,
            evidence_fingerprint=record.evidence_fingerprint,
            risk_policy_version=risk.policy_version,
            risk_level=risk.risk_level,
            authorized_by=f"human:{actor}",
            tenant_id=(record.tenant_id or "default"),
        )
        db.refresh(record)
        emit_story_event(
            session_factory,
            tenant_id=(record.tenant_id or "default"),
            incident_id=record.incident_id,
            node=record.target_service,
            event_type="authorized",
            status="approved",
            source="operator",
            detail=f"Human approved {record.recommended_action} by {actor} under {risk.policy_version}",
        )
        return record, issued.raw_token
    finally:
        db.close()


def execute_approved_decision(
    decision_id: int,
    session_factory,
    coordinator,
    authorization_token: str | None = None,
    prometheus_url: str | None = None,
    logs: list[str] | None = None,
    metrics_override: dict[str, Any] | None = None,
    k8s_state_override: dict[str, Any] | None = None,
    app_signals_override: dict[str, Any] | None = None,
    post_metrics_override: dict[str, Any] | None = None,
    post_k8s_state_override: dict[str, Any] | None = None,
    post_app_signals_override: dict[str, Any] | None = None,
    notify_fn=None,
) -> dict[str, Any]:
    """Revalidate immediately before execution, consume authorization, delegate to Coordinator, verify app outcome."""
    cfg = coordinator.policy_config

    if is_kill_switch_active():
        return {"decision_id": decision_id, "status": "denied", "reason": "RECOVERY_KILL_SWITCH is active."}

    db = session_factory()
    try:
        record = db.get(RecoveryDecisionRecord, decision_id)
        if record is None:
            raise ValueError(f"Decision {decision_id} not found")

        if not record.safety_approved:
            return {"decision_id": decision_id, "status": "denied", "reason": "Decision was rejected by deterministic safety validation."}

        if record.approval_status != "approved" or not record.approved_fingerprint:
            return {"decision_id": decision_id, "status": "denied", "reason": "Explicit authorization is required."}

        if record.approved_fingerprint != record.recommendation_fingerprint:
            return {"decision_id": decision_id, "status": "denied", "reason": "Approval does not match current recommendation fingerprint."}

        if record.execution_status != "not_executed":
            return {"decision_id": decision_id, "status": "skipped", "reason": f"Already {record.execution_status}."}

        if not authorization_token:
            return {"decision_id": decision_id, "status": "denied", "reason": "Single-use authorization_token is required."}

        incident = db.get(IncidentRecord, record.incident_id)
        incident_active = incident is not None and incident.status in {"open", "recovering"}
        attempt_count, last_attempt_at = _get_recent_attempt_state(
            db, record.target_service, record.incident_id
        )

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
        exec_tenant_id = incident.tenant_id if incident is not None and incident.tenant_id else (record.tenant_id or "default")
    finally:
        db.close()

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

    emit_story_event(
        session_factory,
        tenant_id=exec_tenant_id,
        incident_id=incident_id,
        node=rec.target_service,
        event_type="action_start",
        status="in_progress",
        source="system",
        detail=f"Coordinator starting {rec.recommended_action} on {rec.target_service}",
    )

    # Sole execution authority: RecoveryCoordinator (atomically consumes authorization token).
    coord_result = coordinator.process_incident(
        incident_id,
        approved_action=rec.recommended_action,
        approved_replicas=rec.requested_replicas,
        decision_id=decision_id,
        approved_fingerprint=rec.fingerprint(incident_id),
        authorization_token=authorization_token,
        evidence_fingerprint=fresh_evidence.evidence_fingerprint(),
    )

    pod_ready = coord_result.get("outcome") == "success" and coord_result.get("verification_status") == "passed"
    coord_executed = "outcome" in coord_result
    emit_story_event(
        session_factory,
        tenant_id=exec_tenant_id,
        incident_id=incident_id,
        node=rec.target_service,
        event_type="action_end",
        status=coord_result.get("outcome") or coord_result.get("status", "denied"),
        source="system",
        detail=f"Coordinator result for {rec.recommended_action}: {coord_result.get('outcome') or coord_result.get('status')}",
    )

    if not coord_executed:
        db = session_factory()
        try:
            r = db.get(RecoveryDecisionRecord, decision_id)
            r.execution_status = coord_result.get("status", "denied")
            db.commit()
        finally:
            db.close()
        return {
            "decision_id": decision_id,
            "status": "denied",
            "coordinator_result": coord_result,
        }

    canary_signals: dict[str, Any] | None = None
    if (
        pod_ready
        and rec.target_service == "background-job-worker"
        and post_app_signals_override is None
    ):
        canary_signals = _verify_worker_canary_job(session_factory)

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
    if canary_signals is not None:
        merged_app = dict(post_evidence.app_signals or {})
        merged_app.update(canary_signals)
        post_evidence = replace(post_evidence, app_signals=merged_app)
    app_outcome = verify_application_outcome(post_evidence, pod_ready=pod_ready, pre_evidence=fresh_evidence)

    should_escalate = False
    escalation_reason = ""
    attempted_list: list[dict[str, Any]] = []
    tenant_id = "default"

    db = session_factory()
    try:
        r = db.get(RecoveryDecisionRecord, decision_id)
        inc = db.get(IncidentRecord, incident_id)
        tenant_id = (inc.tenant_id if inc and inc.tenant_id else "default")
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

        if app_outcome.verified and app_outcome.status == "passed":
            if inc is not None:
                inc.status = "resolved"
                inc.resolved_at = datetime.now(timezone.utc)
            record_circuit_breaker_outcome(db, rec.target_service, success=True)
            v_type = "verification_pass"
        else:
            v_type = "verification_inconclusive" if app_outcome.status == "inconclusive" else "verification_fail"
            # Never falsely resolve incident on failed or inconclusive verification.
            if latest_hist is not None and pod_ready:
                latest_hist.outcome = "failed"
                latest_hist.verification_status = app_outcome.status
                latest_hist.details = app_outcome.summary
                record_circuit_breaker_outcome(db, rec.target_service, success=False, reason=app_outcome.summary)
            elif latest_hist is None and pod_ready:
                record_circuit_breaker_outcome(db, rec.target_service, success=False, reason=app_outcome.summary)

            attempted_list = _get_incident_failed_attempts(db, incident_id)
            failed_count = sum(1 for a in attempted_list if a["outcome"] == "failed")
            if inc is not None:
                if app_outcome.status == "inconclusive":
                    inc.status = "open"
                    inc.resolved_at = None
                    should_escalate = True
                    escalation_reason = f"Verification inconclusive: {app_outcome.summary}"
                elif failed_count >= 2:
                    inc.status = "failed"
                    should_escalate = True
                    escalation_reason = f"Recovery failed {failed_count} times: {app_outcome.summary}"
                else:
                    inc.status = "open"
                    inc.resolved_at = None
        db.commit()
    finally:
        db.close()

    emit_story_event(
        session_factory,
        tenant_id=tenant_id,
        incident_id=incident_id,
        node=rec.target_service,
        event_type=v_type,
        status=app_outcome.status,
        source="system",
        detail=app_outcome.summary,
    )

    escalation_id = None
    if should_escalate:
        esc = create_escalation(
            incident_id=incident_id,
            session_factory=session_factory,
            reason=escalation_reason,
            diagnosed_root_cause=rec.diagnosed_root_cause,
            evidence=post_evidence.to_sanitized_dict(),
            rejected_actions=[rec.recommended_action],
            attempted_recoveries=attempted_list,
            decision_id=decision_id,
            tenant_id=tenant_id,
            notify_fn=notify_fn,
        )
        escalation_id = esc.id

    return {
        "decision_id": decision_id,
        "coordinator_result": coord_result,
        "app_verification": app_outcome.to_dict(),
        "escalation_id": escalation_id,
    }


def run_autonomous_recovery(
    incident_id: int,
    session_factory,
    coordinator,
    recommender: LLMRecommender | None = None,
    prometheus_url: str | None = None,
    logs: list[str] | None = None,
    metrics_override: dict[str, Any] | None = None,
    k8s_state_override: dict[str, Any] | None = None,
    app_signals_override: dict[str, Any] | None = None,
    post_metrics_override: dict[str, Any] | None = None,
    post_k8s_state_override: dict[str, Any] | None = None,
    post_app_signals_override: dict[str, Any] | None = None,
    enabled_pairs: set[tuple[str, str, str]] | None = None,
    autonomy_enabled: bool | None = None,
    allow_rule_fallback: bool = True,
    notify_fn=None,
    _stale_retry_count: int = 0,
) -> dict[str, Any]:
    """Single Phase 5 autonomous pipeline:
    evidence -> AI recommendation -> deterministic safety -> versioned risk policy
    -> (single-use authorization -> RecoveryCoordinator -> app verification) OR escalate.
    """
    cfg = coordinator.policy_config

    if is_kill_switch_active():
        return {"incident_id": incident_id, "status": "escalated", "reason": "RECOVERY_KILL_SWITCH is active."}

    decision = recommend_for_incident(
        incident_id=incident_id,
        session_factory=session_factory,
        recommender=recommender,
        k8s_client=coordinator.k8s_client,
        policy_config=cfg,
        prometheus_url=prometheus_url,
        logs=logs,
        metrics_override=metrics_override,
        k8s_state_override=k8s_state_override,
        app_signals_override=app_signals_override,
        allow_rule_fallback=allow_rule_fallback,
    )

    # Evidence can legitimately change while a diagnosis is in flight, especially
    # when a short worker fault expires. A fresh, independently healthy observation
    # is a non-executing no-action result; keep the incident unresolved and avoid
    # escalating a cleared signal.
    if _fresh_worker_evidence_has_no_degradation(decision):
        db = session_factory()
        try:
            current_decision = db.get(RecoveryDecisionRecord, decision.id)
            if current_decision is not None:
                current_decision.execution_status = "no_action"
                db.commit()
        finally:
            db.close()
        return {
            "incident_id": incident_id,
            "decision_id": decision.id,
            "status": "no_active_degradation",
            "reason": "Fresh worker heartbeats, replica readiness, and application metrics show no current degradation.",
        }

    ev_dict = json.loads(decision.evidence_json or "{}")
    app_sig = ev_dict.get("app_signals") or {}
    metrics_sig = ev_dict.get("metrics") or {}

    # Check evidence freshness (stale evidence blocks autonomous recovery).
    evidence_fresh = False
    collected_at_raw = ev_dict.get("collected_at")
    if collected_at_raw:
        try:
            collected_dt = datetime.fromisoformat(str(collected_at_raw).replace("Z", "+00:00"))
            if collected_dt.tzinfo is None:
                collected_dt = collected_dt.replace(tzinfo=timezone.utc)
            max_age = int(os.getenv("EVIDENCE_MAX_AGE_SECONDS", "120"))
            evidence_fresh = (datetime.now(timezone.utc) - collected_dt).total_seconds() <= max_age
        except ValueError:
            evidence_fresh = False

    # Never interpret missing dependency evidence as healthy.
    required_dep_keys = ("postgres_healthy", "redis_healthy", "kafka_healthy", "db_connections_pct")
    has_all_deps = all(k in app_sig for k in required_dep_keys)
    if not evidence_fresh or not has_all_deps:
        deps_healthy = False
    else:
        db_conns = float(app_sig.get("db_connections_pct", 100))
        ext_fail = float(metrics_sig.get("external_api_failure_rate", 0) or 0)
        pg_ok = app_sig.get("postgres_healthy") is True
        redis_ok = app_sig.get("redis_healthy") is True
        kafka_ok = app_sig.get("kafka_healthy") is True
        deps_healthy = pg_ok and redis_ok and kafka_ok and db_conns < 85 and ext_fail < 0.2

    # Enforce tenant-specific AutonomyPolicyRecord if configured (empty allowlist denies all autonomous actions).
    effective_autonomy = autonomy_enabled
    effective_pairs = enabled_pairs
    db_pol = session_factory()
    try:
        inc_row = db_pol.get(IncidentRecord, incident_id)
        tenant_id_for_pol = (inc_row.tenant_id if inc_row and inc_row.tenant_id else "default")
        pol = db_pol.scalar(select(AutonomyPolicyRecord).where(AutonomyPolicyRecord.tenant_id == tenant_id_for_pol))
        if pol is not None:
            if pol.kill_switch:
                return {"incident_id": incident_id, "status": "escalated", "reason": "Tenant recovery kill switch is active."}
            if effective_autonomy is None:
                effective_autonomy = pol.autonomy_enabled
            else:
                effective_autonomy = bool(effective_autonomy and pol.autonomy_enabled)
            pol_pairs = {
                tuple(p.strip() for p in item.split(":"))
                for item in json.loads(pol.enabled_pairs_json or "[]")
                if len(item.split(":")) == 3
            }
            # Empty tenant allowlist explicitly denies autonomous actions (never fall back to defaults).
            effective_pairs = pol_pairs if effective_pairs is None else (effective_pairs & pol_pairs)
    finally:
        db_pol.close()

    risk = evaluate_risk_policy(
        fault=decision.diagnosed_root_cause,
        action=decision.recommended_action,
        target=decision.target_service,
        recommender_source=decision.recommender_source,
        enabled_pairs=effective_pairs,
        autonomy_enabled=effective_autonomy,
        dependencies_healthy=deps_healthy,
    )

    # Escalate if safety rejected OR risk policy requires escalation (fail-closed default).
    if not decision.safety_approved or risk.requires_escalation or not risk.autonomy_eligible:
        safety_reasons = json.loads(decision.safety_reasons_json or "[]")
        esc_reason = risk.reason if decision.safety_approved else "; ".join(safety_reasons)
        db = session_factory()
        try:
            attempted = _get_incident_failed_attempts(db, incident_id)
            inc = db.get(IncidentRecord, incident_id)
            tenant_id = inc.tenant_id if inc and inc.tenant_id else "default"
            inc_status = inc.status if inc is not None else None
            has_verified_pass = (
                db.scalar(
                    select(RecoveryDecisionRecord.id).where(
                        RecoveryDecisionRecord.incident_id == incident_id,
                        RecoveryDecisionRecord.outcome_verified.is_(True),
                    )
                )
                is not None
            )
            in_flight = (
                db.scalar(
                    select(RecoveryHistory.id).where(
                        RecoveryHistory.incident_id == incident_id,
                        RecoveryHistory.outcome == "pending",
                    )
                )
                is not None
            )
        finally:
            db.close()

        # Do not open an actionable human escalation for duplicate cooldown rejections
        # when the incident is already recovering in-flight or resolved with verified recovery.
        is_cooldown_reject = "cooldown active" in esc_reason.lower()
        if is_cooldown_reject and (
            (inc_status == "resolved" and has_verified_pass)
            or (inc_status == "recovering" and in_flight)
        ):
            return {
                "incident_id": incident_id,
                "decision_id": decision.id,
                "status": "skipped_duplicate_cooldown",
                "reason": esc_reason,
            }

        esc = create_escalation(
            incident_id=incident_id,
            session_factory=session_factory,
            reason=esc_reason,
            diagnosed_root_cause=decision.diagnosed_root_cause,
            evidence=json.loads(decision.evidence_json or "{}"),
            rejected_actions=[decision.recommended_action] if not decision.safety_approved else [],
            attempted_recoveries=attempted,
            decision_id=decision.id,
            tenant_id=tenant_id,
            notify_fn=notify_fn,
        )
        emit_story_event(
            session_factory,
            tenant_id=tenant_id,
            incident_id=incident_id,
            node=decision.target_service,
            event_type="escalated",
            status="escalated",
            source=decision.recommender_source,
            detail=f"Escalation #{esc.id} created: {esc_reason}",
            idempotency_key=f"autonomous-escalated:{tenant_id}:{incident_id}",
        )
        return {
            "incident_id": incident_id,
            "decision_id": decision.id,
            "status": "escalated",
            "escalation_id": esc.id,
            "risk_level": risk.risk_level,
            "risk_policy_version": risk.policy_version,
            "reason": esc_reason,
        }

    # Authorize autonomously under the versioned deterministic risk policy (never AI confidence).
    db = session_factory()
    try:
        r = db.get(RecoveryDecisionRecord, decision.id)
        r.approval_status = "approved"
        r.approved_by = f"autonomy:{risk.policy_version}"
        r.approved_at = datetime.now(timezone.utc)
        r.approved_fingerprint = r.recommendation_fingerprint
        db.commit()

        issued = issue_authorization(
            db=db,
            decision_id=r.id,
            incident_id=r.incident_id,
            action=r.recommended_action,
            target_service=r.target_service,
            requested_replicas=r.requested_replicas,
            evidence_fingerprint=r.evidence_fingerprint,
            risk_policy_version=risk.policy_version,
            risk_level=risk.risk_level,
            authorized_by=f"autonomy:{risk.policy_version}",
            tenant_id=(r.tenant_id or "default"),
        )
        emit_story_event(
            session_factory,
            tenant_id=(r.tenant_id or "default"),
            incident_id=r.incident_id,
            node=r.target_service,
            event_type="authorized",
            status="approved",
            source=r.recommender_source,
            detail=f"Authorized {r.recommended_action} under risk policy {risk.policy_version} ({risk.risk_level})",
        )
    finally:
        db.close()

    exec_res = execute_approved_decision(
        decision_id=decision.id,
        session_factory=session_factory,
        coordinator=coordinator,
        authorization_token=issued.raw_token,
        prometheus_url=prometheus_url,
        logs=logs,
        metrics_override=metrics_override,
        k8s_state_override=k8s_state_override,
        app_signals_override=app_signals_override,
        post_metrics_override=post_metrics_override,
        post_k8s_state_override=post_k8s_state_override,
        post_app_signals_override=post_app_signals_override,
        notify_fn=notify_fn,
    )
    stale_reasons = exec_res.get("reasons") or []
    if (
        exec_res.get("status") == "rejected"
        and _stale_retry_count < 1
        and any("Recommendation is stale" in str(reason) for reason in stale_reasons)
    ):
        # Never execute the stale recommendation. Collect evidence and diagnose once
        # more through the complete policy, authorization, and execution path.
        return run_autonomous_recovery(
            incident_id=incident_id,
            session_factory=session_factory,
            coordinator=coordinator,
            recommender=recommender,
            prometheus_url=prometheus_url,
            logs=logs,
            metrics_override=metrics_override,
            k8s_state_override=k8s_state_override,
            app_signals_override=app_signals_override,
            post_metrics_override=post_metrics_override,
            post_k8s_state_override=post_k8s_state_override,
            post_app_signals_override=post_app_signals_override,
            enabled_pairs=enabled_pairs,
            autonomy_enabled=autonomy_enabled,
            allow_rule_fallback=allow_rule_fallback,
            notify_fn=notify_fn,
            _stale_retry_count=_stale_retry_count + 1,
        )
    if exec_res.get("status") not in {"denied", "rejected", "skipped"}:
        exec_res["status"] = "autonomous_executed"
    exec_res["risk_level"] = risk.risk_level
    exec_res["risk_policy_version"] = risk.policy_version
    return exec_res

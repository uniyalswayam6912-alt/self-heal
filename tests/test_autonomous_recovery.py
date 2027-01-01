import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest

from backend.auth_service.database import SessionLocal
from backend.observability.incidents import IncidentRecord, RecoveryDecisionRecord, SystemStoryEvent
from backend.recovery_coordinator.coordinator import RecoveryCoordinator
from backend.recovery_coordinator.policies import PolicyConfig
from backend.recovery_intelligence.escalation import (
    acknowledge_escalation,
    assign_escalation,
    create_escalation,
    list_escalations,
    resolve_escalation,
)
from backend.recovery_intelligence.evidence import OperationalEvidence
from backend.recovery_intelligence.recommender import LLMRecommender, RecoveryRecommendation
from backend.recovery_intelligence.risk_policy import evaluate_risk_policy
from backend.recovery_intelligence.safeguards import (
    acquire_target_lock,
    check_circuit_breaker,
    check_global_rate_limit,
    consume_authorization_atomically,
    issue_authorization,
    record_circuit_breaker_outcome,
    release_target_lock,
)
from backend.recovery_intelligence import service as recovery_service
from backend.recovery_intelligence.service import run_autonomous_recovery


def _new_incident(service="background-job-worker", tenant_id="tenant-a", failure_type="pod_crash", severity="high") -> int:
    db = SessionLocal()
    try:
        inc = IncidentRecord(
            tenant_id=tenant_id,
            failure_type=failure_type,
            severity=severity,
            affected_service=service,
            status="open",
            description="Operational degradation detected",
        )
        db.add(inc)
        db.commit()
        db.refresh(inc)
        return inc.id
    finally:
        db.close()


def test_versioned_risk_policy_ignores_confidence_and_defaults_fail_closed():
    # Even if globally enabled, unlisted combo escalates
    unlisted = evaluate_risk_policy(
        fault="mystery_fault",
        action="restart_deployment",
        target="auth-service",
        recommender_source="llm",
        enabled_pairs={("mystery_fault", "restart_deployment", "auth-service")},
        autonomy_enabled=True,
    )
    assert unlisted.risk_level == "unlisted"
    assert unlisted.autonomy_eligible is False
    assert unlisted.requires_escalation is True

    # Global off -> fail-closed
    off = evaluate_risk_policy(
        fault="pod_crash",
        action="restart_pod",
        target="api-gateway",
        recommender_source="llm",
        enabled_pairs={("pod_crash", "restart_pod", "api-gateway")},
        autonomy_enabled=False,
    )
    assert off.autonomy_eligible is False
    assert off.requires_escalation is True

    # Rule fallback can authorize ONLY explicitly enabled LOW-risk pair
    low_rule = evaluate_risk_policy(
        fault="pod_crash",
        action="restart_pod",
        target="api-gateway",
        recommender_source="rule_fallback",
        enabled_pairs={("pod_crash", "restart_pod", "api-gateway")},
        autonomy_enabled=True,
    )
    assert low_rule.risk_level == "low"
    assert low_rule.autonomy_eligible is True

    med_rule = evaluate_risk_policy(
        fault="kafka_consumer_backlog",
        action="scale_deployment",
        target="background-job-worker",
        recommender_source="rule_fallback",
        enabled_pairs={("kafka_consumer_backlog", "scale_deployment", "background-job-worker")},
        autonomy_enabled=True,
    )
    assert med_rule.risk_level == "medium"
    assert med_rule.autonomy_eligible is False
    assert med_rule.requires_escalation is True


def test_autonomous_pipeline_escalates_db_and_external_api_without_restarting():
    mock_k8s = MagicMock()
    coord = RecoveryCoordinator(
        session_factory=SessionLocal,
        k8s_client=mock_k8s,
        policy_config=PolicyConfig(cooldown_seconds=60, max_retries=2),
        verifier_fn=lambda svc, k8s, timeout_seconds: (True, "ok"),
    )
    notified = []

    def fake_notify(user_id, email, title, body):
        notified.append((user_id, title))
        return "sent", "notification:1"

    inc_db = _new_incident(service="auth-service", failure_type="service_unhealthy", severity="critical")
    res_db = run_autonomous_recovery(
        incident_id=inc_db,
        session_factory=SessionLocal,
        coordinator=coord,
        recommender=LLMRecommender(api_key=""),
        metrics_override={"http_error_rate": 0.3, "p95_latency_seconds": 3.5},
        k8s_state_override={"replicas": 2, "ready_replicas": 2},
        app_signals_override={"db_connections_pct": 96},
        logs=["ERROR too many clients already"],
        enabled_pairs={("database_saturation", "restart_deployment", "auth-service")},
        autonomy_enabled=True,
        notify_fn=fake_notify,
    )
    assert res_db["status"] == "escalated"

    inc_ext = _new_incident(service="integration-service", failure_type="service_unhealthy", severity="high")
    res_ext = run_autonomous_recovery(
        incident_id=inc_ext,
        session_factory=SessionLocal,
        coordinator=coord,
        recommender=LLMRecommender(api_key=""),
        metrics_override={"external_api_failure_rate": 0.45, "p95_latency_seconds": 4.2},
        k8s_state_override={"replicas": 1, "ready_replicas": 1},
        app_signals_override={},
        logs=["ERROR 429 rate limit exceeded"],
        autonomy_enabled=True,
        notify_fn=fake_notify,
    )
    assert res_ext["status"] == "escalated"
    mock_k8s.restart_deployment.assert_not_called()
    mock_k8s.restart_pod.assert_not_called()
    assert len(notified) == 2


def test_autonomous_recovery_rediagnoses_stale_evidence_and_returns_safe_no_action(monkeypatch):
    monkeypatch.setenv("RECOVERY_KILL_SWITCH", "false")
    monkeypatch.setenv("RECOVERY_POLL_SECONDS", "1")
    incident_id = _new_incident(
        service="background-job-worker",
        tenant_id=f"expiry-refresh-{datetime.now(timezone.utc).timestamp()}",
        failure_type="worker_or_process_crash",
    )
    evidence_rows = [
        OperationalEvidence(
            incident_id=incident_id,
            affected_service="background-job-worker",
            severity="high",
            incident_status="open",
            failure_signal="worker_or_process_crash",
            description="worker heartbeat degraded",
            metrics={"job_failure_rate": 0.2},
            k8s_state={"replicas": 2, "ready_replicas": 1, "available_replicas": 1},
            app_signals={
                "postgres_healthy": True,
                "redis_healthy": True,
                "kafka_healthy": True,
                "db_connections_pct": 20,
                "worker_heartbeats": {
                    "status": "degraded",
                    "healthy_workers": ["worker-healthy"],
                    "stale_workers": ["worker-stale"],
                },
                "worker_heartbeats_healthy": False,
            },
            collected_at=datetime.now(timezone.utc).isoformat(),
        ),
        OperationalEvidence(
            incident_id=incident_id,
            affected_service="background-job-worker",
            severity="high",
            incident_status="open",
            failure_signal="worker_or_process_crash",
            description="all workers healthy after fault expiry",
            metrics={"job_failure_rate": 0.0, "http_error_rate": 0.0, "kafka_consumer_lag": 0},
            k8s_state={"replicas": 2, "ready_replicas": 2, "available_replicas": 2},
            app_signals={
                "postgres_healthy": True,
                "redis_healthy": True,
                "kafka_healthy": True,
                "db_connections_pct": 20,
                "worker_heartbeats": {
                    "status": "healthy",
                    "healthy_workers": ["worker-a", "worker-b"],
                    "stale_workers": [],
                },
                "worker_heartbeats_healthy": True,
            },
            collected_at=datetime.now(timezone.utc).isoformat(),
        ),
    ]

    def collect_evidence(**kwargs):
        return evidence_rows.pop(0)

    monkeypatch.setattr(recovery_service, "collect_incident_evidence", collect_evidence)

    class _ChangingEvidenceRecommender:
        calls = 0

        def recommend(self, evidence, allow_rule_fallback=True):
            self.calls += 1
            active = self.calls == 1
            return RecoveryRecommendation(
                diagnosed_root_cause="worker_or_process_crash" if active else "no_active_degradation",
                recommended_action="restart_pod" if active else "no_action",
                target_service="background-job-worker",
                requested_replicas=None,
                confidence=0.9,
                reasoning="Diagnosis uses the current evidence snapshot.",
                supporting_evidence=["current worker heartbeat and replica evidence"],
                recommender_source="llm",
                model_name="test-model",
                evidence_fingerprint=evidence.evidence_fingerprint(),
            )

    recommender = _ChangingEvidenceRecommender()
    execution_calls = []

    def reject_first_stale_decision(**kwargs):
        decision_id = kwargs["decision_id"]
        execution_calls.append(decision_id)
        db = SessionLocal()
        try:
            decision = db.get(RecoveryDecisionRecord, decision_id)
            decision.safety_approved = False
            decision.safety_reasons_json = json.dumps([
                "Recommendation is stale: system evidence changed since recommendation was created."
            ])
            decision.execution_status = "rejected_revalidation"
            db.commit()
        finally:
            db.close()
        return {
            "decision_id": decision_id,
            "status": "rejected",
            "reasons": ["Recommendation is stale: system evidence changed since recommendation was created."],
        }

    monkeypatch.setattr(recovery_service, "execute_approved_decision", reject_first_stale_decision)
    result = run_autonomous_recovery(
        incident_id=incident_id,
        session_factory=SessionLocal,
        coordinator=RecoveryCoordinator(session_factory=SessionLocal, k8s_client=MagicMock()),
        recommender=recommender,
        enabled_pairs={("worker_or_process_crash", "restart_pod", "background-job-worker")},
        autonomy_enabled=True,
    )

    assert result["status"] == "no_active_degradation"
    assert recommender.calls == 2
    assert len(execution_calls) == 1
    db = SessionLocal()
    try:
        incident = db.get(IncidentRecord, incident_id)
        assert incident.status == "open"
        assert incident.resolved_at is None
        decisions = db.query(RecoveryDecisionRecord).filter_by(incident_id=incident_id).order_by(RecoveryDecisionRecord.id).all()
        assert [item.recommended_action for item in decisions] == ["restart_pod", "no_action"]
        assert decisions[0].execution_status == "rejected_revalidation"
        assert decisions[1].execution_status == "no_action"
    finally:
        db.close()


def test_repeated_autonomous_escalation_emits_one_story_event(monkeypatch):
    monkeypatch.setenv("RECOVERY_KILL_SWITCH", "false")
    tenant = f"story-dedupe-{datetime.now(timezone.utc).timestamp()}"
    inc_id = _new_incident(
        service="auth-service",
        tenant_id=tenant,
        failure_type="database_saturation",
        severity="critical",
    )
    coord = RecoveryCoordinator(
        session_factory=SessionLocal,
        k8s_client=MagicMock(),
        policy_config=PolicyConfig(cooldown_seconds=60, max_retries=2),
    )
    kwargs = {
        "incident_id": inc_id,
        "session_factory": SessionLocal,
        "coordinator": coord,
        "recommender": LLMRecommender(api_key=""),
        "metrics_override": {"http_error_rate": 0.3},
        "k8s_state_override": {"replicas": 2, "ready_replicas": 2},
        "app_signals_override": {
            "db_connections_pct": 96,
            "postgres_healthy": True,
            "redis_healthy": True,
            "kafka_healthy": True,
        },
        "logs": ["ERROR too many clients already"],
        "autonomy_enabled": True,
        "notify_fn": lambda *args: ("sent", "test-notification"),
    }

    first = run_autonomous_recovery(**kwargs)
    second = run_autonomous_recovery(**kwargs)
    assert first["status"] == "escalated"
    assert second["status"] == "escalated"
    assert first["escalation_id"] == second["escalation_id"]

    db = SessionLocal()
    try:
        events = db.query(SystemStoryEvent).filter_by(
            incident_id=inc_id,
            tenant_id=tenant,
            event_type="escalated",
        ).all()
        assert len(events) == 1
        assert events[0].idempotency_key == f"autonomous-escalated:{tenant}:{inc_id}"
    finally:
        db.close()


def test_kill_switch_blocks_autonomous_and_coordinator_execution(monkeypatch):
    monkeypatch.setenv("RECOVERY_KILL_SWITCH", "true")
    mock_k8s = MagicMock()
    coord = RecoveryCoordinator(
        session_factory=SessionLocal,
        k8s_client=mock_k8s,
        policy_config=PolicyConfig(),
    )
    inc_id = _new_incident()
    r_coord = coord.process_incident(inc_id)
    assert r_coord["status"] == "denied"
    assert "KILL_SWITCH" in r_coord["reason"]

    r_auto = run_autonomous_recovery(
        incident_id=inc_id,
        session_factory=SessionLocal,
        coordinator=coord,
        autonomy_enabled=True,
    )
    assert r_auto["status"] == "escalated"
    assert "KILL_SWITCH" in r_auto["reason"]
    mock_k8s.restart_deployment.assert_not_called()


def test_single_use_authorization_lock_and_circuit_breaker():
    inc_id = _new_incident(service="api-gateway")
    db = SessionLocal()
    try:
        from backend.observability.incidents import RecoveryDecisionRecord
        rec = RecoveryDecisionRecord(
            incident_id=inc_id,
            recommender_source="llm",
            evidence_json="{}",
            evidence_fingerprint="evfp1",
            diagnosed_root_cause="pod_crash",
            recommended_action="restart_pod",
            target_service="api-gateway",
            confidence=0.9,
            reasoning="single pod unhealthy",
            recommendation_fingerprint="recfp1",
            safety_approved=True,
        )
        db.add(rec)
        db.commit()
        db.refresh(rec)

        issued = issue_authorization(
            db=db,
            decision_id=rec.id,
            incident_id=inc_id,
            action="restart_pod",
            target_service="api-gateway",
            requested_replicas=None,
            evidence_fingerprint="evfp1",
            risk_policy_version="1.0.0",
            risk_level="low",
            authorized_by="autonomy:1.0.0",
            ttl_seconds=60,
        )
        ok1, _, _ = consume_authorization_atomically(
            db, issued.raw_token, inc_id, "restart_pod", "api-gateway", None, "evfp1"
        )
        assert ok1 is True

        # Reuse rejected
        ok2, reason2, _ = consume_authorization_atomically(
            db, issued.raw_token, inc_id, "restart_pod", "api-gateway", None, "evfp1"
        )
        assert ok2 is False
        assert "already consumed" in reason2

        # Per-target lock prevents concurrent execution
        assert acquire_target_lock(db, "api-gateway", inc_id) is True
        assert acquire_target_lock(db, "api-gateway", inc_id + 1) is False
        release_target_lock(db, "api-gateway", inc_id)
        assert acquire_target_lock(db, "api-gateway", inc_id + 1) is True
        release_target_lock(db, "api-gateway", inc_id + 1)

        # Circuit breaker opens after 2 consecutive failures
        record_circuit_breaker_outcome(db, "api-gateway", success=False, reason="fail1", threshold=2, cooldown_seconds=300)
        assert check_circuit_breaker(db, "api-gateway")[0] is True
        record_circuit_breaker_outcome(db, "api-gateway", success=False, reason="fail2", threshold=2, cooldown_seconds=300)
        cb_ok, cb_reason = check_circuit_breaker(db, "api-gateway")
        assert cb_ok is False
        assert "OPEN" in cb_reason
    finally:
        db.close()


def test_escalation_lifecycle_audit_and_tenant_isolation():
    inc_id = _new_incident(service="auth-service", tenant_id="tenant-a", severity="critical")
    esc = create_escalation(
        incident_id=inc_id,
        session_factory=SessionLocal,
        reason="DB pool exhausted",
        diagnosed_root_cause="database_saturation",
        evidence={"db_connections_pct": 97},
        rejected_actions=["restart_deployment"],
        attempted_recoveries=[],
        tenant_id="tenant-a",
        notify_fn=lambda uid, email, title, body: ("sent", "notification:42"),
    )
    assert esc.team == "database"
    assert esc.notification_status == "sent"

    # Cross-tenant access blocked
    assert list_escalations("tenant-b", SessionLocal) == []
    with pytest.raises(PermissionError):
        acknowledge_escalation(esc.id, "tenant-b", "intruder", SessionLocal)
    with pytest.raises(PermissionError):
        assign_escalation(esc.id, "tenant-b", "bob", "intruder", SessionLocal)
    with pytest.raises(PermissionError):
        resolve_escalation(esc.id, "tenant-b", "intruder", SessionLocal)

    # Proper lifecycle in owning tenant
    acked = acknowledge_escalation(esc.id, "tenant-a", "alice", SessionLocal)
    assert acked.status == "acknowledged"
    assigned = assign_escalation(esc.id, "tenant-a", "dba-oncall", "alice", SessionLocal)
    assert assigned.assigned_to == "dba-oncall"

    # A caller-supplied "passed" label without stored verification cannot resolve either record.
    unverified = resolve_escalation(
        esc.id,
        "tenant-a",
        "dba-oncall",
        SessionLocal,
        verified_status="passed",
    )
    assert unverified.status != "resolved"
    assert unverified.human_verification_status == "inconclusive"
    db = SessionLocal()
    try:
        incident = db.get(IncidentRecord, inc_id)
        assert incident.status != "resolved"
        assert incident.resolved_at is None
    finally:
        db.close()

    # Human-assisted resolution blocked when post-evidence shows unhealthy app
    bad_ev = OperationalEvidence(
        incident_id=inc_id,
        affected_service="auth-service",
        severity="critical",
        incident_status="open",
        failure_signal="operational_anomaly",
        description="still bad",
        metrics={"http_error_rate": 0.4},
    )
    still_open = resolve_escalation(esc.id, "tenant-a", "dba-oncall", SessionLocal, post_evidence=bad_ev)
    assert still_open.status != "resolved"
    assert still_open.human_verification_status == "failed"

    good_ev = OperationalEvidence(
        incident_id=inc_id,
        affected_service="auth-service",
        severity="critical",
        incident_status="open",
        failure_signal="operational_anomaly",
        description="healthy now",
        metrics={"http_error_rate": 0.0, "p95_latency_seconds": 0.2},
        app_signals={"integration_healthy": True},
    )
    resolved = resolve_escalation(esc.id, "tenant-a", "dba-oncall", SessionLocal, post_evidence=good_ev)
    assert resolved.status == "resolved"
    assert resolved.human_verification_status == "passed"


def test_autonomous_executes_only_enabled_llm_pair_and_verifies_app_outcome():
    inc_id = _new_incident(service="api-gateway", failure_type="pod_crash", severity="high")
    mock_k8s = MagicMock()
    mock_k8s.restart_pod.return_value = "pod/api-gateway-xyz"
    coord = RecoveryCoordinator(
        session_factory=SessionLocal,
        k8s_client=mock_k8s,
        policy_config=PolicyConfig(cooldown_seconds=60, max_retries=2),
        verifier_fn=lambda svc, k8s, timeout_seconds: (True, "pod ready"),
    )

    llm = LLMRecommender(api_key="fake-key", model="test-model")
    with patch.object(
        llm,
        "_call_llm",
        return_value=json.dumps({
            "diagnosed_root_cause": "pod_crash",
            "recommended_action": "restart_pod",
            "requested_replicas": None,
            "confidence": 0.85,
            "reasoning": "One pod unready while another replica is serving traffic.",
            "supporting_evidence": ["ready_replicas=2"],
        }),
    ):
        res = run_autonomous_recovery(
            incident_id=inc_id,
            session_factory=SessionLocal,
            coordinator=coord,
            recommender=llm,
            metrics_override={"http_error_rate": 0.12},
            k8s_state_override={"replicas": 3, "ready_replicas": 2},
            app_signals_override={"db_connections_pct": 25, "postgres_healthy": True, "redis_healthy": True, "kafka_healthy": True},
            logs=["ERROR pod exited"],
            post_metrics_override={"http_error_rate": 0.0, "p95_latency_seconds": 0.1},
            post_k8s_state_override={"replicas": 3, "ready_replicas": 3},
            post_app_signals_override={"integration_healthy": True},
            enabled_pairs={("pod_crash", "restart_pod", "api-gateway")},
            autonomy_enabled=True,
        )

    assert res["status"] == "autonomous_executed"
    assert res["risk_level"] == "low"
    assert res["app_verification"]["verified"] is True
    mock_k8s.restart_pod.assert_called_once_with("api-gateway")

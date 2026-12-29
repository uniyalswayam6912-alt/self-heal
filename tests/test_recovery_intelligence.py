import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest

from backend.auth_service.database import SessionLocal
from backend.observability.incidents import (
    IncidentRecord,
    RecoveryDecisionRecord,
    RecoveryHistory,
)
from backend.recovery_coordinator.coordinator import RecoveryCoordinator
from backend.recovery_coordinator.policies import PolicyConfig
from backend.recovery_intelligence.evidence import (
    OperationalEvidence,
    collect_incident_evidence,
    get_verified_outcomes,
)
from backend.recovery_intelligence.recommender import (
    LLMRecommender,
    RecoveryRecommendation,
    parse_llm_response,
    recommend_with_rules,
)
from backend.recovery_intelligence.safety import validate_recommendation
from backend.recovery_intelligence.service import (
    approve_decision,
    execute_approved_decision,
    recommend_for_incident,
)
from backend.recovery_intelligence.verifier import verify_application_outcome


def _create_incident(
    affected_service: str = "background-job-worker",
    failure_type: str = "sim:crash",
    severity: str = "critical",
    description: str = '{"simulated": true, "duration_seconds": 30}',
) -> int:
    db = SessionLocal()
    try:
        inc = IncidentRecord(
            failure_type=failure_type,
            severity=severity,
            affected_service=affected_service,
            status="open",
            description=description,
        )
        db.add(inc)
        db.commit()
        db.refresh(inc)
        return inc.id
    finally:
        db.close()


def test_evidence_sanitizes_secrets_pii_and_simulator_labels():
    inc_id = _create_incident(
        affected_service="auth-service",
        failure_type="sim:http_500",
        description='{"simulated": true, "scenario_name": "secret_test"}',
    )
    ev = collect_incident_evidence(
        incident_id=inc_id,
        session_factory=SessionLocal,
        logs=[
            "ERROR login failed for user alice@example.com with Bearer secret-token-abc api_key=sk_123",
            "WARNING failure_simulator injected fault_injection event sim:http_500",
        ],
        metrics_override={"http_error_rate": 0.25},
        k8s_state_override={"replicas": 1, "ready_replicas": 1},
        app_signals_override={},
    )
    blob = json.dumps(ev.to_sanitized_dict())
    assert "sim:http_500" not in blob
    assert "failure_simulator" not in blob
    assert "scenario_name" not in blob
    assert "alice@example.com" not in blob
    assert "secret-token-abc" not in blob
    assert "sk_123" not in blob
    assert ev.failure_signal == "operational_anomaly"


def test_llm_produces_different_recommendations_for_different_root_causes():
    ev_crash = OperationalEvidence(
        incident_id=1,
        affected_service="background-job-worker",
        severity="critical",
        incident_status="open",
        failure_signal="operational_anomaly",
        description="Worker stopped.",
        k8s_state={"replicas": 1, "ready_replicas": 0},
        recent_logs=["ERROR worker exited unexpectedly"],
    )
    ev_db = OperationalEvidence(
        incident_id=2,
        affected_service="auth-service",
        severity="critical",
        incident_status="open",
        failure_signal="operational_anomaly",
        description="DB pool exhausted.",
        app_signals={"db_connections_pct": 96},
        recent_logs=["ERROR too many clients already"],
    )
    llm = LLMRecommender(api_key="fake-key", api_url="https://llm.local/v1/chat/completions", model="test-model")

    def fake_call(evidence):
        if "exited" in " ".join(evidence.recent_logs):
            return json.dumps({
                "diagnosed_root_cause": "worker_crash",
                "recommended_action": "restart_deployment",
                "requested_replicas": None,
                "confidence": 0.9,
                "reasoning": "Zero ready replicas with worker exit log.",
                "supporting_evidence": ["ready_replicas=0"],
            })
        return json.dumps({
            "diagnosed_root_cause": "db_pool_exhaustion",
            "recommended_action": "escalate",
            "requested_replicas": None,
            "confidence": 0.88,
            "reasoning": "DB at 96% connections; restart risks reconnect storm.",
            "supporting_evidence": ["db_connections_pct=96"],
        })

    with patch.object(llm, "_call_llm", side_effect=fake_call):
        r1 = llm.recommend(ev_crash)
        r2 = llm.recommend(ev_db)

    assert r1.recommender_source == "llm"
    assert r1.recommended_action == "restart_deployment"
    assert r2.recommended_action == "escalate"


def test_malformed_unsupported_and_low_confidence_llm_responses_become_unknown():
    ev = OperationalEvidence(
        incident_id=1,
        affected_service="auth-service",
        severity="high",
        incident_status="open",
        failure_signal="operational_anomaly",
        description="Errors elevated.",
        metrics={"http_error_rate": 0.2},
    )

    with pytest.raises(ValueError):
        parse_llm_response("not valid json {{{", ev, "test-model")

    with pytest.raises(ValueError):
        parse_llm_response(json.dumps({
            "diagnosed_root_cause": "bad",
            "recommended_action": "delete_database",
            "confidence": 0.95,
            "reasoning": "Trying destructive action",
        }), ev, "test-model")

    # Low confidence downgrades to unknown
    low = parse_llm_response(json.dumps({
        "diagnosed_root_cause": "unclear",
        "recommended_action": "restart_deployment",
        "confidence": 0.25,
        "reasoning": "Guessing without clear cause",
    }), ev, "test-model")
    assert low.recommended_action == "unknown"

    # LLMRecommender catches invalid response and returns unknown (never crashes or executes)
    llm = LLMRecommender(api_key="fake-key", model="test-model")
    with patch.object(llm, "_call_llm", return_value="INVALID JSON"):
        rec = llm.recommend(ev)
    assert rec.recommended_action == "unknown"

    # Missing telemetry produces unknown even without LLM
    empty_ev = OperationalEvidence(
        incident_id=2,
        affected_service="auth-service",
        severity="low",
        incident_status="open",
        failure_signal="operational_anomaly",
        description="",
    )
    assert recommend_with_rules(empty_ev).recommended_action == "unknown"


def test_safety_layer_rejects_unsafe_rbac_db_saturation_and_coordinator_violations():
    ev_db = OperationalEvidence(
        incident_id=1,
        affected_service="auth-service",
        severity="critical",
        incident_status="open",
        failure_signal="operational_anomaly",
        description="DB saturated",
        app_signals={"db_connections_pct": 95},
        k8s_state={"replicas": 1, "ready_replicas": 1},
    )
    bad_restart = RecoveryRecommendation(
        diagnosed_root_cause="db_saturation",
        recommended_action="restart_deployment",
        target_service="auth-service",
        requested_replicas=None,
        confidence=0.9,
        reasoning="Restarting anyway",
        evidence_fingerprint=ev_db.evidence_fingerprint(),
    )
    s_db = validate_recommendation(bad_restart, ev_db, attempt_count=0, last_attempt_at=None)
    assert s_db.approved_for_execution is False
    assert any("DB connection" in r for r in s_db.reasons)

    # Infra target outside RBAC
    ev_pg = OperationalEvidence(
        incident_id=2,
        affected_service="db",
        severity="critical",
        incident_status="open",
        failure_signal="operational_anomaly",
        description="DB slow",
        k8s_state={"replicas": 1, "ready_replicas": 1},
    )
    bad_target = RecoveryRecommendation(
        diagnosed_root_cause="db_slow",
        recommended_action="restart_deployment",
        target_service="db",
        requested_replicas=None,
        confidence=0.9,
        reasoning="Restart postgres",
        evidence_fingerprint=ev_pg.evidence_fingerprint(),
    )
    assert validate_recommendation(bad_target, ev_pg, 0, None).approved_for_execution is False

    # Cooldown and retry limit enforced
    ev_worker = OperationalEvidence(
        incident_id=3,
        affected_service="background-job-worker",
        severity="high",
        incident_status="open",
        failure_signal="operational_anomaly",
        description="crash",
        k8s_state={"replicas": 1, "ready_replicas": 0},
    )
    rec_worker = RecoveryRecommendation(
        diagnosed_root_cause="worker_crash",
        recommended_action="restart_deployment",
        target_service="background-job-worker",
        requested_replicas=None,
        confidence=0.9,
        reasoning="Restart worker",
        evidence_fingerprint=ev_worker.evidence_fingerprint(),
    )
    cfg = PolicyConfig(cooldown_seconds=60, max_retries=2)
    now = datetime.now(timezone.utc)
    assert validate_recommendation(
        rec_worker, ev_worker, attempt_count=1, last_attempt_at=now - timedelta(seconds=10), config=cfg, now=now
    ).approved_for_execution is False
    assert validate_recommendation(
        rec_worker, ev_worker, attempt_count=2, last_attempt_at=now - timedelta(seconds=120), config=cfg, now=now
    ).approved_for_execution is False


def test_human_approval_required_fingerprint_bound_and_stale_rejected():
    inc_id = _create_incident(affected_service="background-job-worker", failure_type="worker_unhealthy")
    rec_engine = LLMRecommender(api_key="")  # uses rule_fallback clearly labeled

    decision = recommend_for_incident(
        incident_id=inc_id,
        session_factory=SessionLocal,
        recommender=rec_engine,
        metrics_override={"job_failure_rate": 0.4},
        k8s_state_override={"replicas": 2, "ready_replicas": 1},
        app_signals_override={},
        logs=["ERROR worker exited unexpectedly"],
    )
    assert decision.recommender_source == "rule_based"
    assert decision.recommended_action == "restart_pod"
    assert decision.safety_approved is True

    mock_k8s = MagicMock()
    mock_k8s.restart_pod.return_value = "pod/background-job-worker-0"
    coord = RecoveryCoordinator(
        session_factory=SessionLocal,
        k8s_client=mock_k8s,
        policy_config=PolicyConfig(cooldown_seconds=60, max_retries=3),
        verifier_fn=lambda svc, k8s, timeout_seconds: (True, "ready"),
    )

    # Without human approval -> denied
    denied = execute_approved_decision(decision.id, SessionLocal, coord)
    assert denied["status"] == "denied"
    mock_k8s.restart_pod.assert_not_called()

    # Wrong fingerprint -> rejected
    with pytest.raises(ValueError, match="fingerprint mismatch"):
        approve_decision(decision.id, "operator", "wrong-fingerprint", SessionLocal)

    # Approve exact fingerprint -> issues single-use authorization token
    approved, auth_token = approve_decision(decision.id, "operator", decision.recommendation_fingerprint, SessionLocal)
    assert approved.approval_status == "approved"
    assert auth_token

    # Stale state at execution time -> rejected
    stale = execute_approved_decision(
        decision.id,
        SessionLocal,
        coord,
        authorization_token=auth_token,
        metrics_override={"job_failure_rate": 0.0, "http_error_rate": 0.0},
        k8s_state_override={"replicas": 2, "ready_replicas": 2},
        app_signals_override={},
        logs=[],
    )
    assert stale["status"] == "rejected"
    assert any("stale" in r.lower() for r in stale["reasons"])
    mock_k8s.restart_pod.assert_not_called()


def test_app_level_verification_detects_false_recovery_and_records_verified_outcomes():
    # 1. False recovery: pods ready, but app errors & backlog persist
    ev_bad = OperationalEvidence(
        incident_id=1,
        affected_service="background-job-worker",
        severity="high",
        incident_status="open",
        failure_signal="operational_anomaly",
        description="Still failing",
        metrics={"http_error_rate": 0.25, "kafka_consumer_lag": 250, "job_failure_rate": 0.3},
        app_signals={"jobs_by_status": {"queued": 90, "failed": 10}, "duplicate_notification_events": 2},
    )
    outcome_bad = verify_application_outcome(ev_bad, pod_ready=True)
    assert outcome_bad.verified is False
    assert outcome_bad.status == "failed"
    assert outcome_bad.checks["kafka_lag_ok"] is False
    assert outcome_bad.checks["no_duplicate_processing"] is False

    # 2. Full human-approved execution with verified app recovery
    inc_id = _create_incident(affected_service="background-job-worker", failure_type="worker_unhealthy")
    decision = recommend_for_incident(
        incident_id=inc_id,
        session_factory=SessionLocal,
        recommender=LLMRecommender(api_key=""),
        metrics_override={"job_failure_rate": 0.4},
        k8s_state_override={"replicas": 2, "ready_replicas": 1},
        app_signals_override={},
        logs=["ERROR worker exited unexpectedly"],
    )
    _, auth_token = approve_decision(decision.id, "operator", decision.recommendation_fingerprint, SessionLocal)

    mock_k8s = MagicMock()
    mock_k8s.restart_pod.return_value = "pod/background-job-worker-0"
    coord = RecoveryCoordinator(
        session_factory=SessionLocal,
        k8s_client=mock_k8s,
        policy_config=PolicyConfig(cooldown_seconds=60, max_retries=3),
        verifier_fn=lambda svc, k8s, timeout_seconds: (True, "ready"),
    )

    res = execute_approved_decision(
        decision.id,
        SessionLocal,
        coord,
        authorization_token=auth_token,
        metrics_override={"job_failure_rate": 0.4},
        k8s_state_override={"replicas": 2, "ready_replicas": 1},
        app_signals_override={},
        logs=["ERROR worker exited unexpectedly"],
        post_metrics_override={"job_failure_rate": 0.0, "kafka_consumer_lag": 2, "http_error_rate": 0.0},
        post_k8s_state_override={"replicas": 2, "ready_replicas": 2},
        post_app_signals_override={"jobs_by_status": {"queued": 1, "completed": 5}, "duplicate_notification_events": 0},
    )
    assert res["coordinator_result"]["outcome"] == "success"
    assert res["app_verification"]["verified"] is True

    verified = get_verified_outcomes(SessionLocal, affected_service="background-job-worker")
    assert len(verified) == 1
    assert verified[0]["recommended_action"] == "restart_pod"


def test_rule_baseline_covers_all_five_scenarios():
    from backend.recovery_intelligence.evaluate import run_evaluation

    report = run_evaluation(repeats=5)
    assert report["evaluation_kind"] == "deterministic_sanity_check_not_benchmark_accuracy"
    assert report["rule_baseline"]["summary"]["harmful"] == 0
    assert report["rule_baseline"]["summary"]["correct"] == 25
    assert report["noisy_rule_check"]["summary"]["harmful"] == 0
    assert len(report["noisy_rule_check"]["runs"]) == 5


def test_coordinator_blocks_direct_approved_action_bypass():
    inc_id = _create_incident(affected_service="background-job-worker", failure_type="worker_unhealthy")
    decision = recommend_for_incident(
        incident_id=inc_id,
        session_factory=SessionLocal,
        recommender=LLMRecommender(api_key=""),
        metrics_override={"job_failure_rate": 0.4},
        k8s_state_override={"replicas": 2, "ready_replicas": 1},
        app_signals_override={},
        logs=["ERROR worker exited unexpectedly"],
    )

    mock_k8s = MagicMock()
    coord = RecoveryCoordinator(
        session_factory=SessionLocal,
        k8s_client=mock_k8s,
        policy_config=PolicyConfig(cooldown_seconds=60, max_retries=3),
        verifier_fn=lambda svc, k8s, timeout_seconds: (True, "ready"),
    )

    # 1. Missing decision_id / fingerprint
    r1 = coord.process_incident(inc_id, approved_action="restart_pod")
    assert r1["status"] == "denied"

    # 2. Unapproved decision
    r2 = coord.process_incident(
        inc_id,
        approved_action="restart_pod",
        decision_id=decision.id,
        approved_fingerprint=decision.recommendation_fingerprint,
    )
    assert r2["status"] == "denied"

    # 3. Approved decision with mismatched action
    approve_decision(decision.id, "operator", decision.recommendation_fingerprint, SessionLocal)
    r3 = coord.process_incident(
        inc_id,
        approved_action="restart_deployment",
        decision_id=decision.id,
        approved_fingerprint=decision.recommendation_fingerprint,
    )
    assert r3["status"] == "denied"

    # 4. Approved decision against wrong incident
    other_inc_id = _create_incident(affected_service="auth-service", failure_type="service_down")
    r4 = coord.process_incident(
        other_inc_id,
        approved_action="restart_deployment",
        decision_id=decision.id,
        approved_fingerprint=decision.recommendation_fingerprint,
    )
    assert r4["status"] == "denied"

    mock_k8s.restart_deployment.assert_not_called()
    mock_k8s.restart_pod.assert_not_called()


def test_evidence_fingerprint_ignores_harmless_drift_but_detects_safety_changes():
    base = OperationalEvidence(
        incident_id=1,
        affected_service="auth-service",
        severity="high",
        incident_status="open",
        failure_signal="operational_anomaly",
        description="desc",
        metrics={"cpu_percent": 12.1, "memory_rss_mb": 100.0, "http_error_rate": 0.22},
        k8s_state={"replicas": 1, "ready_replicas": 1},
        app_signals={"db_connections_pct": 40, "jobs_by_status": {"queued": 5, "failed": 0}},
    )
    drift = OperationalEvidence(
        incident_id=1,
        affected_service="auth-service",
        severity="high",
        incident_status="open",
        failure_signal="operational_anomaly",
        description="desc",
        metrics={"cpu_percent": 19.7, "memory_rss_mb": 148.3, "http_error_rate": 0.24},
        k8s_state={"replicas": 1, "ready_replicas": 1},
        app_signals={"db_connections_pct": 45, "jobs_by_status": {"queued": 7, "failed": 0}},
    )
    assert base.evidence_fingerprint() == drift.evidence_fingerprint()

    db_saturated = OperationalEvidence(
        incident_id=1,
        affected_service="auth-service",
        severity="high",
        incident_status="open",
        failure_signal="operational_anomaly",
        description="desc",
        metrics={"cpu_percent": 12.1, "memory_rss_mb": 100.0, "http_error_rate": 0.22},
        k8s_state={"replicas": 1, "ready_replicas": 1},
        app_signals={"db_connections_pct": 92, "jobs_by_status": {"queued": 5, "failed": 0}},
    )
    assert base.evidence_fingerprint() != db_saturated.evidence_fingerprint()

    k8s_changed = OperationalEvidence(
        incident_id=1,
        affected_service="auth-service",
        severity="high",
        incident_status="open",
        failure_signal="operational_anomaly",
        description="desc",
        metrics={"cpu_percent": 12.1, "memory_rss_mb": 100.0, "http_error_rate": 0.22},
        k8s_state={"replicas": 2, "ready_replicas": 2},
        app_signals={"db_connections_pct": 40, "jobs_by_status": {"queued": 5, "failed": 0}},
    )
    assert base.evidence_fingerprint() != k8s_changed.evidence_fingerprint()


def test_app_verification_checks_job_progression_duplicates_and_inconclusive():
    # Insufficient telemetry -> inconclusive (not verified)
    empty = OperationalEvidence(
        incident_id=1,
        affected_service="background-job-worker",
        severity="high",
        incident_status="open",
        failure_signal="operational_anomaly",
        description="ready",
    )
    inc_res = verify_application_outcome(empty, pod_ready=True)
    assert inc_res.verified is False
    assert inc_res.status == "inconclusive"

    # Pre vs post with queued jobs but zero completion progress -> failed
    pre = OperationalEvidence(
        incident_id=1,
        affected_service="background-job-worker",
        severity="high",
        incident_status="open",
        failure_signal="operational_anomaly",
        description="pre",
        app_signals={"jobs_by_status": {"queued": 10, "completed": 5, "failed": 1}},
    )
    post_stuck = OperationalEvidence(
        incident_id=1,
        affected_service="background-job-worker",
        severity="high",
        incident_status="open",
        failure_signal="operational_anomaly",
        description="post",
        app_signals={"jobs_by_status": {"queued": 10, "completed": 5, "failed": 2}, "duplicate_job_executions": 1},
    )
    stuck_res = verify_application_outcome(post_stuck, pod_ready=True, pre_evidence=pre)
    assert stuck_res.verified is False
    assert stuck_res.status == "failed"
    assert stuck_res.checks["job_completion_progressed"] is False
    assert stuck_res.checks["no_new_job_failures"] is False
    assert stuck_res.checks["no_duplicate_job_executions"] is False

    # Progress made with zero new failures/duplicates -> passed
    post_ok = OperationalEvidence(
        incident_id=1,
        affected_service="background-job-worker",
        severity="high",
        incident_status="open",
        failure_signal="operational_anomaly",
        description="post ok",
        app_signals={"jobs_by_status": {"queued": 3, "completed": 12, "failed": 1}, "duplicate_job_executions": 0},
    )
    ok_res = verify_application_outcome(post_ok, pod_ready=True, pre_evidence=pre)
    assert ok_res.verified is True
    assert ok_res.status == "passed"

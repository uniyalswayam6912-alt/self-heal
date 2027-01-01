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
from backend.recovery_intelligence.risk_policy import evaluate_risk_policy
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
                "diagnosed_root_cause": "worker_or_process_crash",
                "recommended_action": "restart_deployment",
                "requested_replicas": None,
                "confidence": 0.9,
                "reasoning": "Zero ready replicas with worker exit log.",
                "supporting_evidence": ["ready_replicas=0"],
            })
        return json.dumps({
            "diagnosed_root_cause": "database_saturation",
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


def _llm_payload(**overrides):
    payload = {
        "diagnosed_root_cause": "worker_or_process_crash",
        "recommended_action": "restart_deployment",
        "requested_replicas": None,
        "confidence": 0.9,
        "reasoning": "Worker process crash is supported by the supplied evidence.",
        "supporting_evidence": ["worker process exited"],
    }
    payload.update(overrides)
    return payload


def test_llm_response_with_exact_policy_code_and_all_fields_is_accepted():
    ev = OperationalEvidence(
        incident_id=1,
        affected_service="background-job-worker",
        severity="high",
        incident_status="open",
        failure_signal="worker_or_process_crash",
        description="Worker exited unexpectedly.",
        recent_logs=["worker process exited"],
    )
    rec = parse_llm_response(json.dumps(_llm_payload()), ev, "test-model")
    assert rec.recommender_source == "llm"
    assert rec.model_name == "test-model"
    assert rec.diagnosed_root_cause == "worker_or_process_crash"
    assert rec.recommended_action == "restart_deployment"


def test_llm_recommendation_remains_subject_to_independent_deterministic_policy():
    ev = OperationalEvidence(
        incident_id=3,
        affected_service="auth-service",
        severity="critical",
        incident_status="open",
        failure_signal="database_saturation",
        description="Database connection pool is saturated.",
        app_signals={"db_connections_pct": 97},
    )
    rec = parse_llm_response(
        json.dumps(
            _llm_payload(
                diagnosed_root_cause="database_saturation",
                recommended_action="restart_deployment",
                reasoning="Restart proposed despite database saturation.",
            )
        ),
        ev,
        "test-model",
    )
    policy = evaluate_risk_policy(
        rec.diagnosed_root_cause,
        rec.recommended_action,
        rec.target_service,
        recommender_source=rec.recommender_source,
    )
    assert rec.recommender_source == "llm"
    assert policy.requires_escalation is True
    assert policy.autonomy_eligible is False


def test_llm_response_rejects_unknown_codes_malformed_json_and_missing_fields():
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

    with pytest.raises(ValueError, match="Unsupported LLM diagnosed_root_cause"):
        parse_llm_response(
            json.dumps(_llm_payload(diagnosed_root_cause="free_form_diagnosis")), ev, "test-model"
        )

    missing = _llm_payload()
    del missing["supporting_evidence"]
    with pytest.raises(ValueError, match="schema mismatch"):
        parse_llm_response(json.dumps(missing), ev, "test-model")

    with pytest.raises(ValueError, match="Unsupported LLM recommended_action"):
        parse_llm_response(
            json.dumps(_llm_payload(recommended_action="delete_database")), ev, "test-model"
        )

    with pytest.raises(ValueError, match="below minimum"):
        parse_llm_response(
            json.dumps(_llm_payload(confidence=0.25)), ev, "test-model"
        )

    # LLMRecommender catches invalid response and returns unknown (never crashes or executes)
    llm = LLMRecommender(api_key="fake-key", model="test-model")
    with patch.object(llm, "_call_llm", return_value="INVALID JSON"):
        rec = llm.recommend(ev)
    assert rec.recommended_action == "unknown"
    assert rec.recommender_source == "llm_rejected"

    low_llm = LLMRecommender(api_key="fake-key", model="test-model")
    with patch.object(low_llm, "_call_llm", return_value=json.dumps(_llm_payload(confidence=0.25))):
        low_rec = low_llm.recommend(ev)
    assert low_rec.recommended_action == "unknown"
    assert low_rec.recommender_source == "llm_rejected"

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
    no_call_llm = LLMRecommender(api_key="fake-key", model="test-model")
    with patch.object(no_call_llm, "_call_llm", side_effect=AssertionError("must not call LLM")):
        no_call = no_call_llm.recommend(empty_ev)
    assert no_call.recommender_source == "rule_fallback"
    assert no_call.model_name is None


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

    ev_worker_no_heartbeat = OperationalEvidence(
        incident_id=101,
        affected_service="background-job-worker",
        severity="high",
        incident_status="open",
        failure_signal="worker_or_process_crash",
        description="No worker heartbeat is healthy.",
        k8s_state={"replicas": 2, "ready_replicas": 2},
        app_signals={
            "worker_heartbeats": {
                "status": "unhealthy",
                "healthy_workers": [],
                "stale_workers": ["worker-a", "worker-b"],
            },
            "worker_heartbeats_healthy": False,
        },
    )
    stale_k8s_restart = RecoveryRecommendation(
        diagnosed_root_cause="worker_or_process_crash",
        recommended_action="restart_pod",
        target_service="background-job-worker",
        requested_replicas=None,
        confidence=0.9,
        reasoning="Kubernetes reports ready replicas, but app heartbeats report none healthy.",
        evidence_fingerprint=ev_worker_no_heartbeat.evidence_fingerprint(),
    )
    worker_safety = validate_recommendation(
        stale_k8s_restart,
        ev_worker_no_heartbeat,
        attempt_count=0,
        last_attempt_at=None,
    )
    assert worker_safety.approved_for_execution is False
    assert any("healthy remaining worker heartbeat" in reason for reason in worker_safety.reasons)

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
        app_signals_override={
            "worker_heartbeats": {"status": "degraded", "healthy_workers": ["worker-b"], "stale_workers": ["worker-a"]},
            "worker_heartbeats_healthy": False,
        },
        logs=["ERROR worker exited unexpectedly"],
    )
    assert decision.recommender_source == "rule_fallback"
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
        app_signals_override={
            "worker_heartbeats": {"status": "degraded", "healthy_workers": ["worker-b"], "stale_workers": ["worker-a"]},
            "worker_heartbeats_healthy": False,
        },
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
        app_signals_override={
            "worker_heartbeats": {"status": "degraded", "healthy_workers": ["worker-b"], "stale_workers": ["worker-a"]},
            "worker_heartbeats_healthy": False,
        },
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
        app_signals_override={
            "worker_heartbeats": {"status": "degraded", "healthy_workers": ["worker-b"], "stale_workers": ["worker-a"]},
            "worker_heartbeats_healthy": False,
        },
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

"""Phase 7: Automated end-to-end validation suite covering all 12 failure/recovery scenarios."""

import pytest

from backend.auth_service.database import SessionLocal
from backend.recovery_intelligence.system_validation import run_system_validation


def test_system_e2e_all_12_scenarios_pass(monkeypatch):
    monkeypatch.setenv("APP_ENV", "testing")
    monkeypatch.setenv("FAILURE_SIMULATION_ENABLED", "true")

    report = run_system_validation(SessionLocal, use_simulator=True)
    assert report["aborted_reason"] is None
    assert report["total_scenarios"] == 12
    assert report["passed_scenarios"] == 12
    assert report["false_or_unnecessary_recoveries"] == 0
    for s in report["scenarios"]:
        assert s["recovery_successful"] is True, f"Scenario {s['name']} failed: {s}"
        assert s["restored_healthy"] is True


def test_system_e2e_blocks_production_environment(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("FAILURE_SIMULATION_ENABLED", "true")

    with pytest.raises(PermissionError, match="forbidden in environment"):
        run_system_validation(SessionLocal, use_simulator=True)


def test_system_e2e_aborts_if_restoration_unhealthy(monkeypatch):
    monkeypatch.setenv("APP_ENV", "testing")
    monkeypatch.setenv("FAILURE_SIMULATION_ENABLED", "true")

    report = run_system_validation(
        SessionLocal,
        health_check_fn=lambda: False,
        use_simulator=True,
    )
    assert report["aborted_reason"] == "Environment unhealthy after scenario 1"
    assert report["total_scenarios"] == 1


def test_ml_findings_passed_to_llm_and_inconclusive_verification():
    from backend.observability.incidents import IncidentRecord
    from backend.recovery_coordinator.coordinator import RecoveryCoordinator
    from backend.recovery_coordinator.policies import PolicyConfig
    from backend.recovery_intelligence.recommender import LLMRecommender, RecoveryRecommendation
    from backend.recovery_intelligence.service import approve_decision, execute_approved_decision, recommend_for_incident
    from backend.recovery_intelligence.system_validation import _StubK8sClient

    captured_evidence = {}

    class _CapturingRecommender(LLMRecommender):
        @property
        def is_configured(self) -> bool:
            return True

        def recommend(self, evidence, allow_rule_fallback: bool = True):
            captured_evidence["ml_findings"] = evidence.ml_findings
            return RecoveryRecommendation(
                diagnosed_root_cause="worker_or_process_crash",
                recommended_action="restart_deployment",
                target_service="background-job-worker",
                requested_replicas=None,
                confidence=0.9,
                reasoning="ML + telemetry indicate crash",
                recommender_source="llm",
                evidence_fingerprint=evidence.evidence_fingerprint(),
            )

    db = SessionLocal()
    try:
        inc = IncidentRecord(
            failure_type="worker_or_process_crash",
            severity="high",
            affected_service="background-job-worker",
            status="open",
        )
        db.add(inc)
        db.commit()
        db.refresh(inc)
        inc_id = inc.id
    finally:
        db.close()

    k8s = _StubK8sClient()
    policy = PolicyConfig(cooldown_seconds=0, max_retries=2, min_replicas=1, max_replicas=5)
    coord = RecoveryCoordinator(
        session_factory=SessionLocal,
        k8s_client=k8s,
        policy_config=policy,
        verifier_fn=lambda *a, **kw: (True, "ready"),
    )

    d = recommend_for_incident(
        inc_id,
        SessionLocal,
        recommender=_CapturingRecommender(),
        k8s_client=k8s,
        policy_config=policy,
        metrics_override={"http_error_rate": 0.25, "p95_latency_seconds": 1.2},
        k8s_state_override={"replicas": 2, "ready_replicas": 1},
        app_signals_override={},
    )
    assert "ml_detector" in captured_evidence["ml_findings"]
    assert "rule_baseline" in captured_evidence["ml_findings"]

    # Inconclusive verification (empty post-recovery metrics) must NOT resolve incident
    _, tok = approve_decision(d.id, "sre@example.com", d.recommendation_fingerprint, SessionLocal)
    res = execute_approved_decision(
        d.id,
        SessionLocal,
        coord,
        authorization_token=tok,
        metrics_override={"http_error_rate": 0.25, "p95_latency_seconds": 1.2},
        k8s_state_override={"replicas": 2, "ready_replicas": 1},
        app_signals_override={},
        post_metrics_override={},
        post_app_signals_override={},
        notify_fn=lambda *a: ("sent", "noop"),
    )
    assert res["app_verification"]["status"] == "inconclusive"
    assert res["app_verification"]["verified"] is False
    db = SessionLocal()
    try:
        assert db.get(IncidentRecord, inc_id).status != "resolved"
    finally:
        db.close()


def test_escalation_notification_retry_and_tenant_isolation():
    from backend.observability.incidents import EscalationRecord, IncidentRecord
    from backend.recovery_intelligence.escalation import create_escalation, retry_failed_escalation_notifications

    db = SessionLocal()
    try:
        inc = IncidentRecord(
            failure_type="database_saturation",
            severity="critical",
            affected_service="auth-service",
            status="open",
            tenant_id="tenant-x",
        )
        db.add(inc)
        db.commit()
        db.refresh(inc)
        inc_id = inc.id
    finally:
        db.close()

    esc = create_escalation(
        incident_id=inc_id,
        session_factory=SessionLocal,
        reason="DB saturated",
        diagnosed_root_cause="database_saturation",
        tenant_id="tenant-x",
        notify_fn=lambda *a: ("failed", "timeout"),
    )
    assert esc.notification_status == "failed"

    retried = retry_failed_escalation_notifications(SessionLocal, notify_fn=lambda *a: ("sent", "notification:99"))
    assert retried >= 1

    db = SessionLocal()
    try:
        refreshed = db.get(EscalationRecord, esc.id)
        assert refreshed.notification_status == "sent"
        assert refreshed.notification_reference == "notification:99"
    finally:
        db.close()


def test_llm_unavailable_or_timeout_escalates_non_worker_services():
    from backend.observability.incidents import IncidentRecord
    from backend.recovery_coordinator.coordinator import RecoveryCoordinator
    from backend.recovery_coordinator.policies import PolicyConfig
    from backend.recovery_intelligence.recommender import LLMRecommender
    from backend.recovery_intelligence.service import run_autonomous_recovery
    from backend.recovery_intelligence.system_validation import _StubK8sClient

    db = SessionLocal()
    try:
        inc = IncidentRecord(
            failure_type="service_unhealthy",
            severity="high",
            affected_service="auth-service",
            status="open",
        )
        db.add(inc)
        db.commit()
        db.refresh(inc)
        inc_id = inc.id
    finally:
        db.close()

    coord = RecoveryCoordinator(
        session_factory=SessionLocal,
        k8s_client=_StubK8sClient(),
        policy_config=PolicyConfig(cooldown_seconds=0, max_retries=2),
        verifier_fn=lambda *a, **kw: (True, "ready"),
    )

    # Unconfigured LLM on non-worker service must escalate (not silent rule fallback)
    res = run_autonomous_recovery(
        inc_id,
        SessionLocal,
        coord,
        recommender=LLMRecommender(api_key=""),
        metrics_override={"http_error_rate": 0.4},
        k8s_state_override={"replicas": 2, "ready_replicas": 1},
        app_signals_override={},
        autonomy_enabled=True,
        notify_fn=lambda *a: ("sent", "noop"),
    )
    assert res["status"] == "escalated"

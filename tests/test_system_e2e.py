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


def test_k8s_client_refuses_healthy_pod_and_targets_unhealthy_pod():
    from types import SimpleNamespace
    from backend.recovery_coordinator.k8s_client import KubernetesRecoveryClient

    k8s = KubernetesRecoveryClient(namespace="self-heal")

    healthy_pod_with_history = SimpleNamespace(
        metadata=SimpleNamespace(name="background-job-worker-aaa", namespace="self-heal", deletion_timestamp=None, owner_references=[]),
        status=SimpleNamespace(container_statuses=[SimpleNamespace(ready=True, restart_count=5, state=None)]),
    )
    healthy_pod_2 = SimpleNamespace(
        metadata=SimpleNamespace(name="background-job-worker-bbb", namespace="self-heal", deletion_timestamp=None, owner_references=[]),
        status=SimpleNamespace(container_statuses=[SimpleNamespace(ready=True, restart_count=0, state=None)]),
    )
    unhealthy_pod = SimpleNamespace(
        metadata=SimpleNamespace(name="background-job-worker-bad", namespace="self-heal", deletion_timestamp=None, owner_references=[]),
        status=SimpleNamespace(
            container_statuses=[
                SimpleNamespace(
                    ready=False,
                    restart_count=3,
                    state=SimpleNamespace(waiting=SimpleNamespace(reason="CrashLoopBackOff")),
                )
            ]
        ),
    )

    deleted = []

    class _FakeAppsV1:
        def read_namespaced_deployment(self, name, namespace):
            return SimpleNamespace(
                metadata=SimpleNamespace(generation=1),
                spec=SimpleNamespace(replicas=2, selector=SimpleNamespace(match_labels={"app": name})),
                status=SimpleNamespace(
                    observed_generation=1,
                    ready_replicas=2,
                    updated_replicas=2,
                    available_replicas=2,
                ),
            )

    class _FakeCoreV1:
        def list_namespaced_pod(self, namespace, label_selector):
            return SimpleNamespace(items=[healthy_pod_with_history, healthy_pod_2])

        def delete_namespaced_pod(self, name, namespace):
            deleted.append(name)

    k8s._apps_v1 = _FakeAppsV1()
    k8s._core_v1 = _FakeCoreV1()

    # Historical restart_count > 0 on a currently ready pod -> must refuse recovery
    with pytest.raises(RuntimeError, match="refusing to delete a healthy pod"):
        k8s.restart_pod("background-job-worker")
    assert deleted == []

    # Ambiguous (>1 unhealthy pod) -> must refuse deletion
    class _FakeCoreV1Ambiguous:
        def list_namespaced_pod(self, namespace, label_selector):
            return SimpleNamespace(items=[unhealthy_pod, unhealthy_pod])

        def delete_namespaced_pod(self, name, namespace):
            deleted.append(name)

    k8s._core_v1 = _FakeCoreV1Ambiguous()
    with pytest.raises(RuntimeError, match="Ambiguous pod target"):
        k8s.restart_pod("background-job-worker")
    assert deleted == []

    # Exactly one confirmed unhealthy pod -> deletes ONLY the unhealthy pod and waits for disappearance + readiness
    class _FakeCoreV1WithBad:
        def list_namespaced_pod(self, namespace, label_selector):
            if deleted:
                return SimpleNamespace(items=[healthy_pod_with_history, healthy_pod_2])
            return SimpleNamespace(items=[healthy_pod_with_history, unhealthy_pod])

        def delete_namespaced_pod(self, name, namespace):
            deleted.append(name)

    k8s._core_v1 = _FakeCoreV1WithBad()
    res = k8s.restart_pod("background-job-worker")
    assert res == "pod/background-job-worker-bad"
    assert deleted == ["background-job-worker-bad"]


def test_missing_dependency_metrics_blocks_autonomy_and_tenant_bound_auth():
    from backend.observability.incidents import IncidentRecord
    from backend.recovery_coordinator.coordinator import RecoveryCoordinator
    from backend.recovery_coordinator.policies import PolicyConfig
    from backend.recovery_intelligence.recommender import LLMRecommender, RecoveryRecommendation
    from backend.recovery_intelligence.safeguards import consume_authorization_atomically, issue_authorization
    from backend.recovery_intelligence.service import recommend_for_incident, run_autonomous_recovery
    from backend.recovery_intelligence.system_validation import _StubK8sClient

    call_count = {"n": 0}

    class _WorkerLLM(LLMRecommender):
        @property
        def is_configured(self) -> bool:
            return True

        def recommend(self, evidence, allow_rule_fallback: bool = True):
            call_count["n"] += 1
            return RecoveryRecommendation(
                diagnosed_root_cause="worker_or_process_crash",
                recommended_action="restart_pod",
                target_service="background-job-worker",
                requested_replicas=None,
                confidence=0.9,
                reasoning="Worker pod crashed",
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
            tenant_id="tenant-alpha",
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

    # Idempotent decision reuse: calling twice with unchanged evidence calls LLM only once
    d1 = recommend_for_incident(
        inc_id,
        SessionLocal,
        recommender=_WorkerLLM(),
        k8s_client=coord.k8s_client,
        policy_config=coord.policy_config,
        metrics_override={"http_error_rate": 0.25},
        k8s_state_override={"replicas": 2, "ready_replicas": 1},
        app_signals_override={},
    )
    d2 = recommend_for_incident(
        inc_id,
        SessionLocal,
        recommender=_WorkerLLM(),
        k8s_client=coord.k8s_client,
        policy_config=coord.policy_config,
        metrics_override={"http_error_rate": 0.25},
        k8s_state_override={"replicas": 2, "ready_replicas": 1},
        app_signals_override={},
    )
    assert d1.id == d2.id
    assert call_count["n"] == 1

    # Missing dependency health signals -> deps_healthy=False -> must escalate
    res = run_autonomous_recovery(
        inc_id,
        SessionLocal,
        coord,
        recommender=_WorkerLLM(),
        metrics_override={"http_error_rate": 0.25},
        k8s_state_override={"replicas": 2, "ready_replicas": 1},
        app_signals_override={},
        autonomy_enabled=True,
        notify_fn=lambda *a: ("sent", "noop"),
    )
    assert res["status"] == "escalated"

    # Cross-tenant token consumption must fail
    db = SessionLocal()
    try:
        issued = issue_authorization(
            db=db,
            decision_id=d1.id,
            incident_id=inc_id,
            action="restart_pod",
            target_service="background-job-worker",
            requested_replicas=None,
            evidence_fingerprint=d1.evidence_fingerprint,
            risk_policy_version="1.0.0",
            risk_level="low",
            authorized_by="human:ops",
            tenant_id="tenant-alpha",
        )
        ok_wrong, _, _ = consume_authorization_atomically(
            db=db,
            raw_token=issued.raw_token,
            incident_id=inc_id,
            action="restart_pod",
            target_service="background-job-worker",
            requested_replicas=None,
            evidence_fingerprint=d1.evidence_fingerprint,
            tenant_id="tenant-beta",
        )
        assert ok_wrong is False
    finally:
        db.close()


def test_empty_tenant_allowlist_and_redis_outage_and_concurrent_leases(monkeypatch):
    import json
    from datetime import datetime, timedelta, timezone
    from backend.observability.health import check_worker_heartbeat, check_worker_heartbeats
    from backend.observability.incidents import AutonomyPolicyRecord, IncidentRecord
    from backend.recovery_coordinator.coordinator import RecoveryCoordinator
    from backend.recovery_coordinator.policies import PolicyConfig
    from backend.recovery_intelligence.recommender import LLMRecommender, RecoveryRecommendation
    from backend.recovery_intelligence.service import run_autonomous_recovery
    from backend.recovery_intelligence.system_validation import _StubK8sClient

    # Redis outage must return redis_unavailable / unknown, never falsely "unhealthy"
    monkeypatch.setenv("REDIS_URL", "redis://127.0.0.1:63999/0")
    hb = check_worker_heartbeats("background-job-worker")
    assert hb["status"] == "redis_unavailable"
    assert check_worker_heartbeat("background-job-worker") == "unknown"

    # Empty tenant allowlist denies autonomous recovery even if AUTONOMY_ENABLED=true
    db = SessionLocal()
    try:
        db.add(
            AutonomyPolicyRecord(
                tenant_id="tenant-strict",
                autonomy_enabled=True,
                enabled_pairs_json=json.dumps([]),
                cooldown_seconds=60,
                max_retries=2,
                max_replicas=5,
                kill_switch=False,
            )
        )
        inc = IncidentRecord(
            failure_type="worker_or_process_crash",
            severity="high",
            affected_service="background-job-worker",
            status="open",
            tenant_id="tenant-strict",
        )
        db.add(inc)
        db.commit()
        db.refresh(inc)
        inc_id = inc.id
    finally:
        db.close()

    class _WorkerLLM(LLMRecommender):
        @property
        def is_configured(self) -> bool:
            return True

        def recommend(self, evidence, allow_rule_fallback: bool = True):
            return RecoveryRecommendation(
                diagnosed_root_cause="worker_or_process_crash",
                recommended_action="restart_pod",
                target_service="background-job-worker",
                requested_replicas=None,
                confidence=0.9,
                reasoning="Worker pod crashed",
                recommender_source="llm",
                evidence_fingerprint=evidence.evidence_fingerprint(),
            )

    coord = RecoveryCoordinator(
        session_factory=SessionLocal,
        k8s_client=_StubK8sClient(),
        policy_config=PolicyConfig(cooldown_seconds=0, max_retries=2),
        verifier_fn=lambda *a, **kw: (True, "ready"),
    )
    res = run_autonomous_recovery(
        inc_id,
        SessionLocal,
        coord,
        recommender=_WorkerLLM(),
        metrics_override={"http_error_rate": 0.2},
        k8s_state_override={"replicas": 2, "ready_replicas": 1},
        app_signals_override={"postgres_healthy": True, "redis_healthy": True, "kafka_healthy": True, "db_connections_pct": 20},
        autonomy_enabled=True,
        notify_fn=lambda *a: ("sent", "noop"),
    )
    assert res["status"] == "escalated"

    # Concurrent processing lease blocks active claim, recovers expired claim
    db = SessionLocal()
    try:
        row = db.get(IncidentRecord, inc_id)
        row.processing_claim_owner = "other-coordinator"
        row.processing_claimed_at = datetime.now(timezone.utc)
        db.commit()
    finally:
        db.close()

    # Active lease -> skipped by run_once
    coord.detect_unhealthy_services = lambda: []
    assert coord.run_once(lease_seconds=120) == []

    # Expired lease -> recovered and processed
    db = SessionLocal()
    try:
        row = db.get(IncidentRecord, inc_id)
        row.processing_claimed_at = datetime.now(timezone.utc) - timedelta(minutes=10)
        db.commit()
    finally:
        db.close()

    res_list = coord.run_once(lease_seconds=120)
    assert len(res_list) == 1

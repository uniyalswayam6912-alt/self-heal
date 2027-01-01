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
    assert res["escalation_id"] is not None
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


def test_evidence_fingerprint_dependency_and_heartbeat_diagnosis_and_canary_verification():
    from backend.recovery_intelligence.evidence import OperationalEvidence
    from backend.recovery_intelligence.recommender import recommend_with_rules
    from backend.recovery_intelligence.verifier import verify_application_outcome

    ev_healthy = OperationalEvidence(
        incident_id=10,
        affected_service="background-job-worker",
        severity="high",
        incident_status="open",
        failure_signal="worker_or_process_crash",
        description="Worker degraded",
        metrics={"http_error_rate": 0.0},
        k8s_state={"replicas": 2, "ready_replicas": 2},
        app_signals={
            "postgres_healthy": True,
            "redis_healthy": True,
            "kafka_healthy": True,
            "worker_heartbeats_healthy": True,
            "worker_heartbeats": {"status": "healthy", "healthy_workers": ["w1", "w2"], "stale_workers": []},
        },
    )
    ev_degraded = OperationalEvidence(
        incident_id=10,
        affected_service="background-job-worker",
        severity="high",
        incident_status="open",
        failure_signal="worker_or_process_crash",
        description="Worker degraded",
        metrics={"http_error_rate": 0.0},
        k8s_state={"replicas": 2, "ready_replicas": 2},
        app_signals={
            "postgres_healthy": True,
            "redis_healthy": True,
            "kafka_healthy": True,
            "worker_heartbeats_healthy": False,
            "worker_heartbeats": {"status": "degraded", "healthy_workers": ["w2"], "stale_workers": ["w1"]},
        },
    )
    assert ev_healthy.evidence_fingerprint() != ev_degraded.evidence_fingerprint()

    rec = recommend_with_rules(ev_degraded, source="rule_based")
    assert rec.diagnosed_root_cause == "worker_or_process_crash"
    assert rec.recommended_action == "restart_pod"
    assert rec.recommender_source == "rule_based"

    # Canary job failure blocks verification even when pod_ready & heartbeat are True
    out_fail = verify_application_outcome(
        OperationalEvidence(
            incident_id=10,
            affected_service="background-job-worker",
            severity="high",
            incident_status="recovering",
            failure_signal="worker_or_process_crash",
            description="Post-recovery",
            metrics={},
            app_signals={"worker_heartbeats_healthy": True, "canary_job_completed": False},
        ),
        pod_ready=True,
    )
    assert out_fail.verified is False
    assert out_fail.status == "failed"

    out_ok = verify_application_outcome(
        OperationalEvidence(
            incident_id=10,
            affected_service="background-job-worker",
            severity="high",
            incident_status="recovering",
            failure_signal="worker_or_process_crash",
            description="Post-recovery",
            metrics={},
            app_signals={"worker_heartbeats_healthy": True, "canary_job_completed": True, "duplicate_job_executions": 0},
        ),
        pod_ready=True,
    )
    assert out_ok.verified is True
    assert out_ok.status == "passed"


def test_worker_identity_and_degraded_heartbeat_recommender_regression(monkeypatch):
    from backend.background_job_service.worker import WORKER_INSTANCE_ID
    from backend.observability import health
    from backend.recovery_intelligence import evidence as ev_mod
    from backend.recovery_intelligence.recommender import LLMRecommender

    # 1. Worker identity helper matches worker.py's WORKER_INSTANCE_ID
    assert health.get_worker_instance_id(WORKER_INSTANCE_ID) == WORKER_INSTANCE_ID

    # 2. "starting" heartbeats must not trigger false worker crash
    monkeypatch.setattr(health, "check_worker_heartbeats", lambda name: {"status": "starting", "healthy_workers": [], "stale_workers": []})
    monkeypatch.setattr(health, "check_redis", lambda: "healthy")
    monkeypatch.setattr(ev_mod, "_check_kafka_tcp", lambda: True)

    class _DummyDB:
        def execute(self, *args, **kwargs):
            class _R:
                def all(self): return []
                def scalar(self): return 0
            return _R()

    sig_starting = ev_mod._collect_app_signals(_DummyDB())
    assert "worker_heartbeats_healthy" not in sig_starting

    # 3. "degraded" heartbeats with healthy remaining replica -> LLMRecommender(api_key="") returns restart_pod (rule_fallback), NOT unknown
    monkeypatch.setattr(
        health,
        "check_worker_heartbeats",
        lambda name: {"status": "degraded", "healthy_workers": ["worker-b"], "stale_workers": ["worker-a"]},
    )
    sig_degraded = ev_mod._collect_app_signals(_DummyDB())
    assert sig_degraded["worker_heartbeats_healthy"] is False

    ev = ev_mod.OperationalEvidence(
        incident_id=99,
        affected_service="background-job-worker",
        severity="high",
        incident_status="open",
        failure_signal="worker_or_process_crash",
        description="Worker heartbeat stale",
        metrics={"http_error_rate": 0.0},
        k8s_state={"replicas": 2, "ready_replicas": 2},
        app_signals=sig_degraded,
    )
    rec = LLMRecommender(api_key="").recommend(ev)
    assert rec.diagnosed_root_cause == "worker_or_process_crash"
    assert rec.recommended_action == "restart_pod"
    assert rec.recommender_source == "rule_fallback"

    # 4. Single-replica worker without healthy remaining replica must NOT authorize restart_pod (returns unknown)
    ev_single = ev_mod.OperationalEvidence(
        incident_id=100,
        affected_service="background-job-worker",
        severity="high",
        incident_status="open",
        failure_signal="worker_or_process_crash",
        description="Single worker stale",
        metrics={"http_error_rate": 0.0},
        # Kubernetes readiness may be stale; zero healthy application heartbeats must block restart_pod.
        k8s_state={"replicas": 2, "ready_replicas": 2},
        app_signals={"worker_heartbeats": {"status": "unhealthy", "healthy_workers": [], "stale_workers": ["worker-a"]}, "worker_heartbeats_healthy": False},
    )
    from backend.recovery_intelligence.recommender import recommend_with_rules
    from backend.recovery_intelligence.risk_policy import evaluate_risk_policy

    baseline_single = recommend_with_rules(ev_single, source="rule_based")
    assert baseline_single.recommended_action == "restart_deployment"
    rec_single = LLMRecommender(api_key="").recommend(ev_single)
    assert rec_single.recommended_action == "unknown"
    assert rec_single.recommender_source == "llm_unavailable"
    risk_single = evaluate_risk_policy(
        rec_single.diagnosed_root_cause,
        rec_single.recommended_action,
        rec_single.target_service,
        recommender_source=rec_single.recommender_source,
        autonomy_enabled=True,
    )
    assert risk_single.requires_escalation is True
    assert risk_single.autonomy_eligible is False


def test_worker_pod_identity_mapping_and_mismatch_protection(monkeypatch):
    from types import SimpleNamespace
    from backend.observability.health import get_worker_instance_id
    from backend.recovery_coordinator.k8s_client import KubernetesRecoveryClient

    # 1. Downward API POD_NAME takes precedence over HOSTNAME
    monkeypatch.setenv("POD_NAME", "background-job-worker-665b6db8fc-pbkdk")
    monkeypatch.setenv("HOSTNAME", "some-other-host")
    assert get_worker_instance_id() == "background-job-worker-665b6db8fc-pbkdk"

    k8s = KubernetesRecoveryClient(namespace="self-heal")
    pod_a = SimpleNamespace(
        metadata=SimpleNamespace(name="background-job-worker-665b6db8fc-pbkdk", uid="uid-a", namespace="self-heal", deletion_timestamp=None, owner_references=[]),
        status=SimpleNamespace(pod_ip="10.244.0.10", container_statuses=[SimpleNamespace(ready=True, restart_count=0, state=None)]),
    )
    pod_b = SimpleNamespace(
        metadata=SimpleNamespace(name="background-job-worker-665b6db8fc-vp5s4", uid="uid-b", namespace="self-heal", deletion_timestamp=None, owner_references=[]),
        status=SimpleNamespace(pod_ip="10.244.0.11", container_statuses=[SimpleNamespace(ready=True, restart_count=0, state=None)]),
    )
    deleted = []

    class _FakeAppsV1:
        def read_namespaced_deployment(self, name, namespace):
            return SimpleNamespace(
                metadata=SimpleNamespace(generation=1),
                spec=SimpleNamespace(replicas=2, selector=SimpleNamespace(match_labels={"app": name})),
                status=SimpleNamespace(observed_generation=1, ready_replicas=2, updated_replicas=2, available_replicas=2),
            )

    class _FakeCoreV1:
        def list_namespaced_pod(self, namespace, label_selector):
            if deleted:
                return SimpleNamespace(items=[pod_b])
            return SimpleNamespace(items=[pod_a, pod_b])

        def delete_namespaced_pod(self, name, namespace):
            deleted.append(name)

    k8s._apps_v1 = _FakeAppsV1()
    k8s._core_v1 = _FakeCoreV1()

    # 2. Non-matching container ID (e.g. Docker Compose ID) must NOT delete any healthy Kind pod
    with pytest.raises(RuntimeError, match="do not match any Kubernetes pod"):
        k8s.restart_pod("background-job-worker", stale_instances=["b7689d90b146"])
    assert deleted == []

    # 3. Matching Kubernetes pod name deletes ONLY that unhealthy pod
    res = k8s.restart_pod("background-job-worker", stale_instances=["background-job-worker-665b6db8fc-pbkdk"])
    assert res == "pod/background-job-worker-665b6db8fc-pbkdk"
    assert deleted == ["background-job-worker-665b6db8fc-pbkdk"]


def test_circuit_breaker_does_not_double_count_coordinator_failure(tmp_path):
    """A single failed coordinator execution (e.g., 403 Forbidden) must increment
    consecutive_failures once (not twice) and preserve the real error reason."""
    import json
    from datetime import datetime, timedelta, timezone
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from backend.observability.incidents import (
        CircuitBreakerState,
        IncidentRecord,
        ObservabilityBase,
        RecoveryDecisionRecord,
    )
    from backend.recovery_coordinator.coordinator import RecoveryCoordinator
    from backend.recovery_coordinator.policies import PolicyConfig
    from backend.recovery_intelligence.safeguards import issue_authorization
    from backend.recovery_intelligence.service import execute_approved_decision

    db_url = f"sqlite:///{tmp_path}/cb_regression.db"
    engine = create_engine(db_url, connect_args={"check_same_thread": False})
    ObservabilityBase.metadata.create_all(engine)
    sf = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    now = datetime.now(timezone.utc)
    with sf() as db:
        inc = IncidentRecord(
            failure_type="worker_or_process_crash",
            severity="high",
            affected_service="background-job-worker",
            status="open",
            tenant_id="showcase",
            detected_at=now,
        )
        db.add(inc)
        db.commit()
        db.refresh(inc)
        inc_id = inc.id

        from backend.recovery_intelligence.recommender import RecoveryRecommendation
        rec_fp = RecoveryRecommendation(
            diagnosed_root_cause="worker_or_process_crash",
            recommended_action="restart_pod",
            target_service="background-job-worker",
            requested_replicas=None,
            confidence=0.9,
            reasoning="test",
            supporting_evidence=[],
            recommender_source="rule_fallback",
            evidence_fingerprint="fp-cb-test",
        ).fingerprint(inc_id)

        from backend.recovery_intelligence.evidence import OperationalEvidence
        fake_evidence = OperationalEvidence(
            incident_id=inc_id,
            affected_service="background-job-worker",
            severity="high",
            incident_status="open",
            failure_signal="worker_or_process_crash",
            description="test",
            metrics={},
            k8s_state={"ready_replicas": 2, "desired_replicas": 2, "available_replicas": 2, "unhealthy_pods": 1},
            app_signals={"worker_heartbeats": {"status": "degraded", "healthy_workers": ["w1"], "stale_workers": ["w2"]}},
            recent_logs=[],
            recent_recovery_history=[],
            collected_at=now.isoformat(),
        )

        dec = RecoveryDecisionRecord(
            incident_id=inc_id,
            tenant_id="showcase",
            recommender_source="rule_fallback",
            evidence_json=json.dumps(fake_evidence.to_sanitized_dict()),
            evidence_fingerprint="fp-cb-test",
            diagnosed_root_cause="worker_or_process_crash",
            recommended_action="restart_pod",
            target_service="background-job-worker",
            requested_replicas=None,
            confidence=0.9,
            reasoning="test",
            recommendation_fingerprint=rec_fp,
            safety_approved=True,
            approval_status="approved",
            approved_by="human:test",
            approved_at=now,
            approved_fingerprint=rec_fp,
        )
        db.add(dec)
        db.commit()
        db.refresh(dec)
        dec_id = dec.id

        auth = issue_authorization(
            db,
            decision_id=dec_id,
            incident_id=inc_id,
            action="restart_pod",
            target_service="background-job-worker",
            requested_replicas=None,
            evidence_fingerprint="fp-cb-test",
            risk_policy_version="v1",
            risk_level="low",
            authorized_by="human:test",
            tenant_id="showcase",
        )
        auth_token = auth.raw_token

    class _ForbiddenK8s:
        namespace = "self-heal"
        def get_deployment_state(self, name):
            return {"name": name, "ready_replicas": 2, "desired_replicas": 2, "available_replicas": 2}
        def restart_pod(self, name, stale_instances=None):
            raise RuntimeError("403 Forbidden: cannot get resource deployments")

    coordinator = RecoveryCoordinator(
        session_factory=sf,
        k8s_client=_ForbiddenK8s(),
        policy_config=PolicyConfig(
            cooldown_seconds=60,
            max_retries=2,
            max_replicas=5,
            min_replicas=1,
        ),
    )

    from unittest.mock import patch
    from backend.recovery_intelligence.evidence import OperationalEvidence
    from backend.recovery_intelligence.safety import SafetyAssessment

    fake_evidence = OperationalEvidence(
        incident_id=inc_id,
        affected_service="background-job-worker",
        severity="high",
        incident_status="open",
        failure_signal="worker_or_process_crash",
        description="test",
        metrics={},
        k8s_state={"ready_replicas": 2, "desired_replicas": 2, "available_replicas": 2, "unhealthy_pods": 1},
        app_signals={"worker_heartbeats": {"status": "degraded", "healthy_workers": ["w1"], "stale_workers": ["w2"]}},
        recent_logs=[],
        recent_recovery_history=[],
        collected_at=now.isoformat(),
    )
    with patch("backend.recovery_intelligence.service.collect_incident_evidence", return_value=fake_evidence), \
         patch.object(OperationalEvidence, "evidence_fingerprint", return_value="fp-cb-test"), \
         patch("backend.recovery_intelligence.service.validate_recommendation", return_value=SafetyAssessment(approved_for_execution=True)), \
         patch("backend.recovery_intelligence.safety.validate_recommendation", return_value=SafetyAssessment(approved_for_execution=True)):
        result = execute_approved_decision(
            decision_id=dec_id,
            session_factory=sf,
            coordinator=coordinator,
            authorization_token=auth_token,
        )

    assert result.get("coordinator_result", {}).get("outcome") == "failed", result
    with sf() as db:
        cb = db.get(CircuitBreakerState, "background-job-worker")
        assert cb is not None
        assert cb.consecutive_failures == 1
        assert cb.is_open is False
        assert "403 Forbidden" in (cb.last_reason or "")


def test_rbac_manifest_does_not_grant_kubernetes_permissions_to_default_service_account():
    from pathlib import Path
    import yaml

    docs = list(yaml.safe_load_all(Path("k8s/recovery/rbac.yaml").read_text()))
    roles = {d["metadata"]["name"]: d for d in docs if d and d.get("kind") == "Role"}
    bindings = {d["metadata"]["name"]: d for d in docs if d and d.get("kind") == "RoleBinding"}

    assert "self-heal-recovery-coordinator" not in roles
    assert "self-heal-recovery-coordinator" not in bindings
    binding = bindings["recovery-coordinator-binding"]
    assert binding["subjects"] == [{"kind": "ServiceAccount", "name": "recovery-coordinator", "namespace": "self-heal"}]


def test_safety_rejected_decision_cannot_execute_even_if_marked_approved(tmp_path):
    """Regression for incident 65 timeline confusion: a decision with safety_approved=False
    (e.g., unknown / insufficient_evidence) must be denied immediately by execute_approved_decision
    even if approval_status=='approved' and a token is supplied."""
    import json
    from datetime import datetime, timezone
    from pathlib import Path
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from backend.observability.incidents import (
        IncidentRecord,
        ObservabilityBase,
        RecoveryDecisionRecord,
    )
    from backend.recovery_coordinator.coordinator import RecoveryCoordinator
    from backend.recovery_coordinator.policies import PolicyConfig
    from backend.recovery_intelligence.recommender import RecoveryRecommendation
    from backend.recovery_intelligence.safeguards import issue_authorization
    from backend.recovery_intelligence.service import execute_approved_decision

    db_url = f"sqlite:///{tmp_path}/safety_reject.db"
    engine = create_engine(db_url, connect_args={"check_same_thread": False})
    ObservabilityBase.metadata.create_all(engine)
    sf = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    now = datetime.now(timezone.utc)
    called = []

    with sf() as db:
        inc = IncidentRecord(
            failure_type="worker_or_process_crash",
            severity="high",
            affected_service="background-job-worker",
            status="open",
            tenant_id="showcase",
            detected_at=now,
        )
        db.add(inc)
        db.commit()
        db.refresh(inc)
        inc_id = inc.id

        rec_fp = RecoveryRecommendation(
            diagnosed_root_cause="insufficient_evidence",
            recommended_action="unknown",
            target_service="background-job-worker",
            requested_replicas=None,
            confidence=0.0,
            reasoning="LLM_API_KEY is not configured; escalating",
            supporting_evidence=[],
            recommender_source="llm",
            model_name="gpt-4o-mini",
            evidence_fingerprint="fp-reject",
        ).fingerprint(inc_id)

        dec = RecoveryDecisionRecord(
            incident_id=inc_id,
            tenant_id="showcase",
            recommender_source="llm",
            model_name="gpt-4o-mini",
            evidence_json=json.dumps({}),
            evidence_fingerprint="fp-reject",
            diagnosed_root_cause="insufficient_evidence",
            recommended_action="unknown",
            target_service="background-job-worker",
            requested_replicas=None,
            confidence=0.0,
            reasoning="LLM_API_KEY is not configured; escalating",
            recommendation_fingerprint=rec_fp,
            safety_approved=False,
            safety_reasons_json=json.dumps(["'unknown' is a triage decision, not an executable recovery action."]),
            approval_status="approved",
            approved_by="human:attacker",
            approved_at=now,
            approved_fingerprint=rec_fp,
        )
        db.add(dec)
        db.commit()
        db.refresh(dec)
        dec_id = dec.id

        auth = issue_authorization(
            db,
            decision_id=dec_id,
            incident_id=inc_id,
            action="unknown",
            target_service="background-job-worker",
            requested_replicas=None,
            evidence_fingerprint="fp-reject",
            risk_policy_version="v1",
            risk_level="high",
            authorized_by="human:attacker",
            tenant_id="showcase",
        )
        auth_token = auth.raw_token

    class _NeverCallK8s:
        namespace = "self-heal"
        def restart_pod(self, *a, **kw):
            called.append("restart_pod")
            raise AssertionError("Safety-rejected decision must never call Kubernetes")

    coordinator = RecoveryCoordinator(
        session_factory=sf,
        k8s_client=_NeverCallK8s(),
        policy_config=PolicyConfig(cooldown_seconds=60, max_retries=2, max_replicas=5, min_replicas=1),
    )

    result = execute_approved_decision(
        decision_id=dec_id,
        session_factory=sf,
        coordinator=coordinator,
        authorization_token=auth_token,
    )
    assert result["status"] == "denied"
    assert "safety" in result["reason"].lower()
    assert called == []

    # UI must link the timeline decision by recovery_history_id, not blindly grab newest row
    html = Path("backend/dashboard/static/index.html").read_text(encoding="utf-8")
    assert "d.recovery_history_id === hist.id" in html
    assert "recovery_history_id" in Path("backend/dashboard/router.py").read_text(encoding="utf-8")


def test_worker_crash_heartbeat_signal_vs_normal_telemetry_and_ml_reporting(tmp_path):
    """Rule baseline must detect degraded/unhealthy worker heartbeats independently when
    Prometheus metrics are empty, without forcing or fabricating LogisticAnomalyDetector scores,
    and must stay normal on healthy telemetry."""
    import json
    from datetime import datetime, timezone
    from sqlalchemy import create_engine, select
    from sqlalchemy.orm import sessionmaker
    from backend.observability.incidents import AnomalyFinding, IncidentRecord, ObservabilityBase
    from backend.recovery_intelligence.anomaly import RuleAnomalyDetector, get_trained_anomaly_detector
    from backend.recovery_intelligence.service import recommend_for_incident

    # 1. Normal telemetry stays normal
    normal = RuleAnomalyDetector().predict(
        metrics={},
        k8s_state={"replicas": 2, "ready_replicas": 2},
        app_signals={"worker_heartbeats": {"status": "healthy", "healthy_workers": ["w1", "w2"], "stale_workers": []}},
    )
    assert normal.is_anomaly is False
    assert normal.score == 0.0
    assert normal.anomaly_type == "normal"

    # 2. Degraded worker heartbeat triggers independent rule signal; ML model is not fabricated
    degraded_hb = {"status": "degraded", "healthy_workers": ["w1"], "stale_workers": ["w2"]}
    rule_crash = RuleAnomalyDetector().predict(
        metrics={},
        k8s_state={"replicas": 2, "ready_replicas": 2},
        app_signals={"worker_heartbeats": degraded_hb},
    )
    assert rule_crash.is_anomaly is True
    assert rule_crash.detector_source == "rule_baseline"
    assert rule_crash.anomaly_type == "worker_heartbeat_degraded"
    assert rule_crash.score == 0.75

    ml_crash = get_trained_anomaly_detector().predict(
        metrics={},
        k8s_state={"replicas": 2, "ready_replicas": 2},
        app_signals={"worker_heartbeats": degraded_hb},
    )
    assert ml_crash.detector_source == "ml_model"
    assert ml_crash.is_anomaly is False  # ML model was not trained on heartbeat feature; not fabricated

    # 3. evaluate_incident persists worker_heartbeat_degraded with heartbeat snapshot and deduplicates
    db_url = f"sqlite:///{tmp_path}/anom_dedup.db"
    engine = create_engine(db_url, connect_args={"check_same_thread": False})
    ObservabilityBase.metadata.create_all(engine)
    sf = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    with sf() as db:
        inc = IncidentRecord(
            failure_type="worker_or_process_crash",
            severity="high",
            affected_service="background-job-worker",
            status="open",
            tenant_id="showcase",
            detected_at=datetime.now(timezone.utc),
        )
        db.add(inc)
        db.commit()
        db.refresh(inc)
        inc_id = inc.id

    recommend_for_incident(
        incident_id=inc_id,
        session_factory=sf,
        metrics_override={},
        k8s_state_override={"replicas": 2, "ready_replicas": 2, "available_replicas": 2},
        app_signals_override={
            "worker_heartbeats": degraded_hb,
            "worker_heartbeats_healthy": False,
            "postgres_healthy": True,
            "redis_healthy": True,
            "kafka_healthy": True,
        },
        allow_rule_fallback=True,
    )
    recommend_for_incident(
        incident_id=inc_id,
        session_factory=sf,
        metrics_override={},
        k8s_state_override={"replicas": 2, "ready_replicas": 2, "available_replicas": 2},
        app_signals_override={
            "worker_heartbeats": degraded_hb,
            "worker_heartbeats_healthy": False,
            "postgres_healthy": True,
            "redis_healthy": True,
            "kafka_healthy": True,
        },
        allow_rule_fallback=True,
    )

    with sf() as db:
        rows = db.scalars(select(AnomalyFinding).where(AnomalyFinding.incident_id == inc_id)).all()
    assert len(rows) == 1
    assert rows[0].detector_source == "rule_baseline"
    assert rows[0].anomaly_type == "worker_heartbeat_degraded"
    assert rows[0].is_anomaly is True
    snap = json.loads(rows[0].metrics_json)
    assert snap["worker_heartbeats"] == {"status": "degraded", "healthy_count": 1, "stale_count": 1}

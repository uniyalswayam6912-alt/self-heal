from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock

import yaml
import pytest

from backend.auth_service.database import SessionLocal
from backend.observability.incidents import IncidentRecord, RecoveryHistory
from backend.recovery_coordinator.coordinator import RecoveryCoordinator
from backend.recovery_coordinator.policies import (
    PolicyConfig,
    evaluate_policy,
    select_recovery_action,
)
from backend.recovery_intelligence.recommender import LLMRecommender, RecoveryRecommendation
from backend.recovery_intelligence.service import approve_decision, recommend_for_incident


def _prepare_authorized_incident(
    affected_service: str,
    failure_type: str,
    policy_config: PolicyConfig,
    logs: list[str] | None = None,
    k8s_state: dict | None = None,
    metrics: dict | None = None,
):
    db = SessionLocal()
    try:
        inc = IncidentRecord(
            failure_type=failure_type,
            severity="critical",
            affected_service=affected_service,
            status="open",
            description="incident for coordinator test",
        )
        db.add(inc)
        db.commit()
        db.refresh(inc)
        inc_id = inc.id
    finally:
        db.close()

    class _MockLLM(LLMRecommender):
        @property
        def is_configured(self) -> bool:
            return True

        def recommend(self, evidence, allow_rule_fallback: bool = True):
            return RecoveryRecommendation(
                diagnosed_root_cause="service_unhealthy",
                recommended_action="restart_deployment",
                target_service=affected_service,
                requested_replicas=None,
                confidence=0.9,
                reasoning="Mock LLM for coordinator test",
                recommender_source="llm",
                evidence_fingerprint=evidence.evidence_fingerprint(),
            )

    decision = recommend_for_incident(
        incident_id=inc_id,
        session_factory=SessionLocal,
        recommender=_MockLLM(),
        policy_config=policy_config,
        metrics_override=metrics or {"job_failure_rate": 0.4},
        k8s_state_override=k8s_state or {"replicas": 1, "ready_replicas": 0},
        app_signals_override={},
        logs=logs or ["ERROR worker exited unexpectedly"],
    )
    approved, raw_token = approve_decision(
        decision.id,
        "operator",
        decision.recommendation_fingerprint,
        SessionLocal,
        policy_config=policy_config,
    )
    return inc_id, approved, raw_token


def test_policy_blocks_destructive_or_unapproved_targets_and_actions():
    cfg = PolicyConfig(cooldown_seconds=60, max_retries=3, min_replicas=1, max_replicas=4)

    d_db = evaluate_policy("db", "restart_deployment", 0, None, config=cfg)
    assert d_db.approved is False

    d_del = evaluate_policy("auth-service", "delete_deployment", 0, None, config=cfg)
    assert d_del.approved is False

    d_scale_hi = evaluate_policy("auth-service", "scale_deployment", 0, None, requested_replicas=10, config=cfg)
    assert d_scale_hi.approved is False

    d_scale_lo = evaluate_policy("auth-service", "scale_deployment", 0, None, requested_replicas=0, config=cfg)
    assert d_scale_lo.approved is False

    d_scale_ok = evaluate_policy("auth-service", "scale_deployment", 0, None, requested_replicas=2, config=cfg)
    assert d_scale_ok.approved is True


def test_policy_enforces_cooldown_and_retry_limit():
    cfg = PolicyConfig(cooldown_seconds=60, max_retries=2)
    now = datetime.now(timezone.utc)

    d_cd = evaluate_policy(
        "api-gateway",
        "restart_deployment",
        attempt_count=1,
        last_attempt_at=now - timedelta(seconds=20),
        config=cfg,
        now=now,
    )
    assert d_cd.approved is False
    assert "Cooldown" in d_cd.reason

    d_ok = evaluate_policy(
        "api-gateway",
        "restart_deployment",
        attempt_count=1,
        last_attempt_at=now - timedelta(seconds=70),
        config=cfg,
        now=now,
    )
    assert d_ok.approved is True

    d_max = evaluate_policy(
        "api-gateway",
        "restart_deployment",
        attempt_count=2,
        last_attempt_at=now - timedelta(seconds=120),
        config=cfg,
        now=now,
    )
    assert d_max.approved is False
    assert "Retry limit" in d_max.reason


def test_recent_claimed_lab_incident_remains_actionable_when_fault_expires_during_diagnosis():
    import json

    db = SessionLocal()
    try:
        incident = IncidentRecord(
            tenant_id="tenant-lab-race",
            failure_type="worker_or_process_crash",
            severity="high",
            affected_service="background-job-worker",
            status="open",
            description=json.dumps({"simulated": True, "duration_seconds": 20}),
            detected_at=datetime.now(timezone.utc),
            processing_claim_owner="recovery-lab-test",
            processing_claimed_at=datetime.now(timezone.utc),
        )
        db.add(incident)
        db.commit()
        db.refresh(incident)
        incident_id = incident.id
    finally:
        db.close()

    class _ExpiryDuringDiagnosis(LLMRecommender):
        def recommend(self, evidence, allow_rule_fallback=True):
            db = SessionLocal()
            try:
                row = db.get(IncidentRecord, incident_id)
                row.status = "resolved"
                row.resolved_at = datetime.now(timezone.utc)
                db.commit()
            finally:
                db.close()
            return RecoveryRecommendation(
                diagnosed_root_cause="worker_or_process_crash",
                recommended_action="restart_pod",
                target_service="background-job-worker",
                requested_replicas=None,
                confidence=0.9,
                reasoning="The simulated worker crash was detected before its fault window expired.",
                supporting_evidence=["one worker heartbeat is healthy", "one worker heartbeat is stale"],
                recommender_source="llm",
                model_name="test-model",
                evidence_fingerprint=evidence.evidence_fingerprint(),
            )

    decision = recommend_for_incident(
        incident_id=incident_id,
        session_factory=SessionLocal,
        recommender=_ExpiryDuringDiagnosis(),
        policy_config=PolicyConfig(cooldown_seconds=60, max_retries=2),
        metrics_override={"job_failure_rate": 0.2},
        k8s_state_override={"replicas": 2, "ready_replicas": 2},
        app_signals_override={
            "worker_heartbeats": {
                "status": "degraded",
                "healthy_workers": ["worker-healthy"],
                "stale_workers": ["worker-stale"],
            },
            "worker_heartbeats_healthy": False,
        },
        logs=["worker heartbeat became stale during the active simulation"],
    )

    assert decision.safety_approved is True
    assert not any("Incident is no longer active" in reason for reason in json.loads(decision.safety_reasons_json or "[]"))
    db = SessionLocal()
    try:
        incident = db.get(IncidentRecord, incident_id)
        assert incident.status == "open"
        assert incident.resolved_at is None
    finally:
        db.close()


def test_recent_claimed_lab_incident_with_verified_recovery_stays_resolved():
    from backend.observability.incidents import RecoveryDecisionRecord
    from backend.recovery_intelligence.service import _incident_active_for_recovery

    db = SessionLocal()
    try:
        incident = IncidentRecord(
            tenant_id="tenant-lab-race",
            failure_type="worker_or_process_crash",
            severity="high",
            affected_service="background-job-worker",
            status="resolved",
            description='{"simulated":true,"duration_seconds":20}',
            detected_at=datetime.now(timezone.utc),
            resolved_at=datetime.now(timezone.utc),
            processing_claim_owner="recovery-lab-test",
            processing_claimed_at=datetime.now(timezone.utc),
        )
        db.add(incident)
        db.commit()
        db.refresh(incident)
        db.add(
            RecoveryDecisionRecord(
                tenant_id="tenant-lab-race",
                incident_id=incident.id,
                recommender_source="rule_fallback",
                evidence_json="{}",
                evidence_fingerprint="verified-lab-evidence",
                diagnosed_root_cause="worker_or_process_crash",
                recommended_action="restart_pod",
                target_service="background-job-worker",
                confidence=0.9,
                reasoning="Recovery was application verified.",
                recommendation_fingerprint="verified-lab-recommendation",
                safety_approved=True,
                outcome_verified=True,
            )
        )
        db.commit()
        assert _incident_active_for_recovery(db, incident) is False
        db.refresh(incident)
        assert incident.status == "resolved"
        assert incident.resolved_at is not None
    finally:
        db.close()

def test_recovery_coordinator_executes_and_verifies_success():
    cfg = PolicyConfig(cooldown_seconds=60, max_retries=2, timeout_seconds=10)
    inc_id, approved, raw_token = _prepare_authorized_incident("auth-service", "service_down", cfg)

    mock_k8s = MagicMock()
    mock_k8s.restart_deployment.return_value = "deployment/auth-service"

    coordinator = RecoveryCoordinator(
        session_factory=SessionLocal,
        k8s_client=mock_k8s,
        policy_config=cfg,
        verifier_fn=lambda svc, k8s, timeout_seconds: (True, "Deployment ready and /health/ready returned 200"),
    )

    result = coordinator.process_incident(
        inc_id,
        approved_action=approved.recommended_action,
        approved_replicas=approved.requested_replicas,
        decision_id=approved.id,
        approved_fingerprint=approved.recommendation_fingerprint,
        authorization_token=raw_token,
    )
    assert result["outcome"] == "success"
    assert result["verification_status"] == "passed"
    mock_k8s.restart_deployment.assert_called_once_with("auth-service")

    db = SessionLocal()
    try:
        inc = db.get(IncidentRecord, inc_id)
        # Coordinator leaves final incident resolution to Phase 5 app-level verification.
        assert inc.status == "recovering"
        assert len(inc.recovery_histories) == 1
        hist = inc.recovery_histories[0]
        assert hist.attempt_number == 1
        assert hist.target_resource == "deployment/auth-service"
        assert hist.outcome == "success"
        assert hist.verification_status == "passed"
    finally:
        db.close()


def test_recovery_coordinator_marks_incident_failed_after_max_retries():
    cfg = PolicyConfig(cooldown_seconds=0, max_retries=2, timeout_seconds=5)
    mock_k8s = MagicMock()
    mock_k8s.restart_deployment.return_value = "deployment/notification-service"

    coordinator = RecoveryCoordinator(
        session_factory=SessionLocal,
        k8s_client=mock_k8s,
        policy_config=cfg,
        verifier_fn=lambda svc, k8s, timeout_seconds: (False, "Deployment did not become ready"),
    )

    inc_id, app1, tok1 = _prepare_authorized_incident("notification-service", "service_unhealthy", cfg)
    r1 = coordinator.process_incident(
        inc_id,
        approved_action=app1.recommended_action,
        approved_replicas=app1.requested_replicas,
        decision_id=app1.id,
        approved_fingerprint=app1.recommendation_fingerprint,
        authorization_token=tok1,
    )
    assert r1["outcome"] == "failed"

    # Second authorized attempt fails
    class _MockLLM2(LLMRecommender):
        @property
        def is_configured(self) -> bool:
            return True

        def recommend(self, evidence, allow_rule_fallback: bool = True):
            return RecoveryRecommendation(
                diagnosed_root_cause="service_unhealthy",
                recommended_action="restart_deployment",
                target_service="notification-service",
                requested_replicas=None,
                confidence=0.9,
                reasoning="Mock LLM for coordinator test",
                recommender_source="llm",
                evidence_fingerprint=evidence.evidence_fingerprint(),
            )

    dec2 = recommend_for_incident(
        incident_id=inc_id,
        session_factory=SessionLocal,
        recommender=_MockLLM2(),
        policy_config=cfg,
        metrics_override={"job_failure_rate": 0.4},
        k8s_state_override={"replicas": 1, "ready_replicas": 0},
        app_signals_override={},
        logs=["ERROR worker exited unexpectedly"],
    )
    app2, tok2 = approve_decision(dec2.id, "operator", dec2.recommendation_fingerprint, SessionLocal, policy_config=cfg)
    r2 = coordinator.process_incident(
        inc_id,
        approved_action=app2.recommended_action,
        approved_replicas=app2.requested_replicas,
        decision_id=app2.id,
        approved_fingerprint=app2.recommendation_fingerprint,
        authorization_token=tok2,
    )
    assert r2["outcome"] == "failed"

    # Third attempt denied by hard 2-failure cap
    r3 = coordinator.process_incident(
        inc_id,
        approved_action=app2.recommended_action,
        approved_replicas=app2.requested_replicas,
        decision_id=app2.id,
        approved_fingerprint=app2.recommendation_fingerprint,
        authorization_token=tok2,
    )
    assert r3["status"] == "denied"

    db = SessionLocal()
    try:
        inc = db.get(IncidentRecord, inc_id)
        assert inc.status == "failed"
        assert len(inc.recovery_histories) == 2
        assert [h.attempt_number for h in sorted(inc.recovery_histories, key=lambda x: x.attempt_number)] == [1, 2]
    finally:
        db.close()


def test_k8s_manifests_and_rbac_are_valid():
    rbac_docs = list(yaml.safe_load_all(Path("k8s/recovery/rbac.yaml").read_text()))
    role = next(d for d in rbac_docs if d["kind"] == "Role")
    verbs = {v for rule in role["rules"] for v in rule["verbs"]}
    resources = {r for rule in role["rules"] for r in rule["resources"]}
    assert "secrets" not in resources
    assert "namespaces" not in resources
    assert "deployments" in resources
    assert "pods" in resources
    assert "patch" in verbs

    for path in Path("k8s/services").glob("*.yaml"):
        docs = list(yaml.safe_load_all(path.read_text()))
        for doc in docs:
            if doc["kind"] == "Deployment" and doc["metadata"]["name"] not in {
                "background-job-worker",
                "background-job-scheduler",
            }:
                container = doc["spec"]["template"]["spec"]["containers"][0]
                assert "livenessProbe" in container, path
                assert "readinessProbe" in container, path
                assert "startupProbe" in container, path

    assert select_recovery_action("high_latency") == "scale_deployment"
    assert select_recovery_action("service_down") == "restart_deployment"


def test_repeated_incidents_do_not_bypass_retry_limit_or_cooldown():
    db = SessionLocal()
    try:
        inc1 = IncidentRecord(
            failure_type="service_down",
            severity="critical",
            affected_service="auth-service",
            status="failed",
            description="first incident",
        )
        db.add(inc1)
        db.commit()
        db.refresh(inc1)
        db.add(
            RecoveryHistory(
                incident_id=inc1.id,
                recovery_action="restart_deployment",
                attempt_number=1,
                outcome="failed",
                started_at=datetime.now(timezone.utc) - timedelta(seconds=10),
            )
        )
        db.commit()
    finally:
        db.close()

    cfg = PolicyConfig(cooldown_seconds=60, max_retries=1, timeout_seconds=5)
    db = SessionLocal()
    try:
        inc2 = IncidentRecord(
            failure_type="service_down",
            severity="critical",
            affected_service="auth-service",
            status="open",
            description="repeated incident",
        )
        db.add(inc2)
        db.commit()
        db.refresh(inc2)
        inc2_id = inc2.id
    finally:
        db.close()

    dec = recommend_for_incident(
        incident_id=inc2_id,
        session_factory=SessionLocal,
        recommender=LLMRecommender(api_key=""),
        policy_config=cfg,
        metrics_override={"job_failure_rate": 0.4},
        k8s_state_override={"replicas": 1, "ready_replicas": 0},
        app_signals_override={},
        logs=["ERROR worker exited unexpectedly"],
    )
    assert dec.safety_approved is False


def test_new_incident_can_recover_after_target_cooldown_but_incident_retry_limit_remains():
    cfg = PolicyConfig(cooldown_seconds=60, max_retries=1, timeout_seconds=5)
    db = SessionLocal()
    try:
        prior = IncidentRecord(
            failure_type="worker_or_process_crash",
            severity="high",
            affected_service="background-job-worker",
            status="open",
            description="prior incident",
        )
        fresh = IncidentRecord(
            failure_type="worker_or_process_crash",
            severity="high",
            affected_service="background-job-worker",
            status="open",
            description="new incident after cooldown",
        )
        db.add_all([prior, fresh])
        db.commit()
        db.refresh(prior)
        db.refresh(fresh)
        fresh_id = fresh.id
        db.add(
            RecoveryHistory(
                incident_id=prior.id,
                recovery_action="restart_pod",
                attempt_number=1,
                outcome="failed",
                started_at=datetime.now(timezone.utc) - timedelta(seconds=61),
            )
        )
        db.commit()
    finally:
        db.close()

    recommendation = recommend_for_incident(
        incident_id=fresh_id,
        session_factory=SessionLocal,
        recommender=LLMRecommender(api_key=""),
        policy_config=cfg,
        metrics_override={"job_failure_rate": 0.2},
        k8s_state_override={"replicas": 2, "ready_replicas": 1},
        app_signals_override={
            "worker_heartbeats": {"status": "degraded", "healthy_workers": ["worker-healthy"], "stale_workers": ["worker-stale"]},
            "worker_heartbeats_healthy": False,
        },
        logs=["worker exited unexpectedly"],
    )
    assert recommendation.safety_approved is True

    db = SessionLocal()
    try:
        db.add(
            RecoveryHistory(
                incident_id=fresh_id,
                recovery_action="restart_pod",
                attempt_number=1,
                outcome="failed",
                started_at=datetime.now(timezone.utc) - timedelta(seconds=61),
            )
        )
        db.commit()
    finally:
        db.close()

    repeated = recommend_for_incident(
        incident_id=fresh_id,
        session_factory=SessionLocal,
        recommender=LLMRecommender(api_key=""),
        policy_config=cfg,
        metrics_override={"job_failure_rate": 0.2},
        k8s_state_override={"replicas": 2, "ready_replicas": 1},
        app_signals_override={
            "worker_heartbeats": {"status": "degraded", "healthy_workers": ["worker-healthy"], "stale_workers": ["worker-stale"]},
            "worker_heartbeats_healthy": False,
        },
        logs=["worker exited unexpectedly"],
    )
    assert repeated.safety_approved is False
    assert any("Retry limit reached" in reason for reason in __import__("json").loads(repeated.safety_reasons_json))


def test_scale_deployment_stops_at_max_replicas():
    db = SessionLocal()
    try:
        inc = IncidentRecord(
            failure_type="high_latency",
            severity="high",
            affected_service="api-gateway",
            status="open",
            description="latency spike",
        )
        db.add(inc)
        db.commit()
        db.refresh(inc)
        inc_id = inc.id
    finally:
        db.close()

    mock_k8s = MagicMock()
    mock_k8s.get_deployment_replicas.return_value = 5

    coordinator = RecoveryCoordinator(
        session_factory=SessionLocal,
        k8s_client=mock_k8s,
        policy_config=PolicyConfig(cooldown_seconds=60, max_retries=2, min_replicas=1, max_replicas=5),
        verifier_fn=lambda svc, k8s, timeout_seconds: (True, "ok"),
    )

    res = coordinator.process_incident(inc_id)
    assert res["status"] == "denied"
    mock_k8s.scale_deployment.assert_not_called()


def test_grafana_uses_secret_and_coordinator_stays_single_replica():
    grafana_docs = list(yaml.safe_load_all(Path("k8s/monitoring/grafana.yaml").read_text()))
    grafana_dep = next(d for d in grafana_docs if d["kind"] == "Deployment")
    env = {e["name"]: e for e in grafana_dep["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert "valueFrom" in env["GF_SECURITY_ADMIN_USER"]
    assert "valueFrom" in env["GF_SECURITY_ADMIN_PASSWORD"]

    recovery_docs = list(yaml.safe_load_all(Path("k8s/recovery/deployment.yaml").read_text()))
    coord_dep = next(d for d in recovery_docs if d["kind"] == "Deployment")
    assert coord_dep["spec"]["replicas"] == 1


def test_k8s_client_rewrites_localhost_kubeconfig_inside_container(monkeypatch):
    from kubernetes import client as k8s_sdk_client
    from kubernetes import config as k8s_sdk_config
    from kubernetes.config.config_exception import ConfigException
    from backend.recovery_coordinator.k8s_client import KubernetesRecoveryClient

    monkeypatch.setenv("KUBECONFIG", "/tmp/test-kubeconfig")
    monkeypatch.delenv("K8S_HOST_ALIAS", raising=False)
    monkeypatch.setattr(k8s_sdk_config, "load_incluster_config", lambda: (_ for _ in ()).throw(ConfigException("not in cluster")))

    def _fake_load_kube_config(config_file=None, client_configuration=None):
        assert config_file == "/tmp/test-kubeconfig"
        client_configuration.host = "https://127.0.0.1:59389"

    monkeypatch.setattr(k8s_sdk_config, "load_kube_config", _fake_load_kube_config)
    monkeypatch.setattr("os.path.exists", lambda p: p == "/.dockerenv")

    captured = {}

    class _FakeApiClient:
        def __init__(self, configuration):
            captured["host"] = configuration.host
            captured["tls_server_name"] = getattr(configuration, "tls_server_name", None)

    monkeypatch.setattr(k8s_sdk_client, "ApiClient", _FakeApiClient)
    monkeypatch.setattr(k8s_sdk_client, "AppsV1Api", lambda api_client=None: ("apps", api_client))
    monkeypatch.setattr(k8s_sdk_client, "CoreV1Api", lambda api_client=None: ("core", api_client))

    k8s = KubernetesRecoveryClient(namespace="self-heal")
    k8s._ensure_clients()

    assert captured["host"] == "https://host.docker.internal:59389"
    assert captured["tls_server_name"] == "localhost"


def test_coordinator_rejects_invalid_service_key_encoding(monkeypatch):
    from fastapi import HTTPException
    from backend.recovery_coordinator.api import _authorize

    monkeypatch.setenv("SERVICE_API_KEY", "bad\ufffdkey")
    with pytest.raises(HTTPException) as exc:
        _authorize("bad-key")
    assert exc.value.status_code == 503
    assert "invalid encoding" in exc.value.detail


def test_lab_recovery_reopens_unverified_simulation_incident_after_expiry(monkeypatch):
    import json
    from fastapi import HTTPException
    from backend.observability.incidents import RecoveryDecisionRecord
    from backend.recovery_coordinator import api as coordinator_api
    from backend.recovery_coordinator.api import LabRecoveryRequest
    from backend.recovery_intelligence import service as ri_service

    db = SessionLocal()
    try:
        inc = IncidentRecord(
            tenant_id="tenant-lab",
            failure_type="worker_or_process_crash",
            severity="high",
            affected_service="background-job-worker",
            status="resolved",
            description=json.dumps({"simulated": True, "duration_seconds": 20}),
        )
        db.add(inc)
        db.commit()
        db.refresh(inc)
        inc_id = inc.id
    finally:
        db.close()

    called = []
    monkeypatch.setenv("SERVICE_API_KEY", "test-internal-service-key")
    monkeypatch.setattr(coordinator_api, "_session_factory", lambda: SessionLocal)
    monkeypatch.setattr(coordinator_api, "RecoveryCoordinator", lambda session_factory: object())
    monkeypatch.setattr(
        ri_service,
        "run_autonomous_recovery",
        lambda **kwargs: (called.append(kwargs["incident_id"]) or {"status": "escalated"}),
    )

    response = coordinator_api.recover_lab_incident(
        LabRecoveryRequest(incident_id=inc_id, tenant_id="tenant-lab"),
        x_service_token="test-internal-service-key",
    )
    assert response["status"] == "escalated"
    assert called == [inc_id]
    db = SessionLocal()
    try:
        incident = db.get(IncidentRecord, inc_id)
        assert incident.status == "open"
        assert incident.resolved_at is None
    finally:
        db.close()


def test_lab_recovery_still_rejects_verified_resolved_incident(monkeypatch):
    import json
    from fastapi import HTTPException
    from backend.observability.incidents import RecoveryDecisionRecord
    from backend.recovery_coordinator import api as coordinator_api
    from backend.recovery_coordinator.api import LabRecoveryRequest

    db = SessionLocal()
    try:
        inc = IncidentRecord(
            tenant_id="tenant-lab",
            failure_type="worker_or_process_crash",
            severity="high",
            affected_service="background-job-worker",
            status="resolved",
            description=json.dumps({"simulated": True, "duration_seconds": 20}),
        )
        db.add(inc)
        db.commit()
        db.refresh(inc)
        inc_id = inc.id
        db.add(RecoveryDecisionRecord(
            tenant_id="tenant-lab",
            incident_id=inc_id,
            recommender_source="rule_fallback",
            evidence_json="{}",
            evidence_fingerprint="verified-evidence",
            diagnosed_root_cause="worker_or_process_crash",
            recommended_action="restart_pod",
            target_service="background-job-worker",
            confidence=0.8,
            reasoning="Verified recovery.",
            recommendation_fingerprint="verified-recommendation",
            safety_approved=True,
            outcome_verified=True,
        ))
        db.commit()
    finally:
        db.close()

    monkeypatch.setenv("SERVICE_API_KEY", "test-internal-service-key")
    monkeypatch.setattr(coordinator_api, "_session_factory", lambda: SessionLocal)
    with pytest.raises(HTTPException) as exc:
        coordinator_api.recover_lab_incident(
            LabRecoveryRequest(incident_id=inc_id, tenant_id="tenant-lab"),
            x_service_token="test-internal-service-key",
        )
    assert exc.value.status_code == 409


def test_lab_recovery_rejects_stale_unverified_simulation_incident(monkeypatch):
    import json
    from datetime import timedelta
    from fastapi import HTTPException
    from backend.recovery_coordinator import api as coordinator_api
    from backend.recovery_coordinator.api import LabRecoveryRequest

    db = SessionLocal()
    try:
        inc = IncidentRecord(
            tenant_id="tenant-lab",
            failure_type="worker_or_process_crash",
            severity="high",
            affected_service="background-job-worker",
            status="resolved",
            description=json.dumps({"simulated": True, "duration_seconds": 20}),
            detected_at=datetime.now(timezone.utc) - timedelta(minutes=10),
        )
        db.add(inc)
        db.commit()
        db.refresh(inc)
        inc_id = inc.id
    finally:
        db.close()

    monkeypatch.setenv("SERVICE_API_KEY", "test-internal-service-key")
    monkeypatch.setenv("EVIDENCE_MAX_AGE_SECONDS", "120")
    monkeypatch.setattr(coordinator_api, "_session_factory", lambda: SessionLocal)
    with pytest.raises(HTTPException) as exc:
        coordinator_api.recover_lab_incident(
            LabRecoveryRequest(incident_id=inc_id, tenant_id="tenant-lab"),
            x_service_token="test-internal-service-key",
        )
    assert exc.value.status_code == 409


def test_lab_recovery_does_not_duplicate_coordinator_loop_claim(monkeypatch):
    from datetime import datetime, timezone
    from backend.recovery_coordinator import api as coordinator_api
    from backend.recovery_coordinator.api import LabRecoveryRequest
    from backend.recovery_intelligence import service as ri_service

    db = SessionLocal()
    try:
        inc = IncidentRecord(
            tenant_id="tenant-lab",
            failure_type="worker_or_process_crash",
            severity="high",
            affected_service="background-job-worker",
            status="open",
            description='{"simulated": true, "duration_seconds": 20}',
            processing_claim_owner="coordinator-loop-test",
            processing_claimed_at=datetime.now(timezone.utc),
        )
        db.add(inc)
        db.commit()
        db.refresh(inc)
        inc_id = inc.id
    finally:
        db.close()

    called = []
    monkeypatch.setenv("SERVICE_API_KEY", "test-internal-service-key")
    monkeypatch.setattr(coordinator_api, "_session_factory", lambda: SessionLocal)
    monkeypatch.setattr(
        ri_service,
        "run_autonomous_recovery",
        lambda **kwargs: called.append(kwargs["incident_id"]),
    )
    result = coordinator_api.recover_lab_incident(
        LabRecoveryRequest(incident_id=inc_id, tenant_id="tenant-lab"),
        x_service_token="test-internal-service-key",
    )
    assert result["status"] == "in_progress"
    assert called == []

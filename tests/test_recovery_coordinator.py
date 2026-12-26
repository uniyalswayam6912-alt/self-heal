from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock

import yaml

from backend.auth_service.database import SessionLocal
from backend.observability.incidents import IncidentRecord, RecoveryHistory
from backend.recovery_coordinator.coordinator import RecoveryCoordinator
from backend.recovery_coordinator.policies import (
    PolicyConfig,
    evaluate_policy,
    select_recovery_action,
)


def test_policy_blocks_destructive_or_unapproved_targets_and_actions():
    cfg = PolicyConfig(cooldown_seconds=60, max_retries=3, min_replicas=1, max_replicas=4)

    # Infrastructure targets like db/kafka/redis must never be restarted/deleted by coordinator
    d_db = evaluate_policy("db", "restart_deployment", 0, None, config=cfg)
    assert d_db.approved is False

    # Disallowed action
    d_del = evaluate_policy("auth-service", "delete_deployment", 0, None, config=cfg)
    assert d_del.approved is False

    # Scaling outside bounds
    d_scale_hi = evaluate_policy("auth-service", "scale_deployment", 0, None, requested_replicas=10, config=cfg)
    assert d_scale_hi.approved is False

    d_scale_lo = evaluate_policy("auth-service", "scale_deployment", 0, None, requested_replicas=0, config=cfg)
    assert d_scale_lo.approved is False

    d_scale_ok = evaluate_policy("auth-service", "scale_deployment", 0, None, requested_replicas=2, config=cfg)
    assert d_scale_ok.approved is True


def test_policy_enforces_cooldown_and_retry_limit():
    cfg = PolicyConfig(cooldown_seconds=60, max_retries=2)
    now = datetime.now(timezone.utc)

    # Cooldown active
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

    # Cooldown elapsed
    d_ok = evaluate_policy(
        "api-gateway",
        "restart_deployment",
        attempt_count=1,
        last_attempt_at=now - timedelta(seconds=70),
        config=cfg,
        now=now,
    )
    assert d_ok.approved is True

    # Retry limit reached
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


def test_recovery_coordinator_executes_and_verifies_success():
    db = SessionLocal()
    try:
        inc = IncidentRecord(
            failure_type="service_down",
            severity="critical",
            affected_service="auth-service",
            status="open",
            description="auth-service unreachable",
        )
        db.add(inc)
        db.commit()
        db.refresh(inc)
        inc_id = inc.id
    finally:
        db.close()

    mock_k8s = MagicMock()
    mock_k8s.restart_deployment.return_value = "deployment/auth-service"

    coordinator = RecoveryCoordinator(
        session_factory=SessionLocal,
        k8s_client=mock_k8s,
        policy_config=PolicyConfig(cooldown_seconds=60, max_retries=3, timeout_seconds=10),
        verifier_fn=lambda svc, k8s, timeout_seconds: (True, "Deployment ready and /health/ready returned 200"),
    )

    result = coordinator.process_incident(inc_id)
    assert result["outcome"] == "success"
    assert result["verification_status"] == "passed"
    mock_k8s.restart_deployment.assert_called_once_with("auth-service")

    db = SessionLocal()
    try:
        inc = db.get(IncidentRecord, inc_id)
        assert inc.status == "resolved"
        assert inc.resolved_at is not None
        assert len(inc.recovery_histories) == 1
        hist = inc.recovery_histories[0]
        assert hist.attempt_number == 1
        assert hist.target_resource == "deployment/auth-service"
        assert hist.outcome == "success"
        assert hist.verification_status == "passed"
    finally:
        db.close()


def test_recovery_coordinator_marks_incident_failed_after_max_retries():
    db = SessionLocal()
    try:
        inc = IncidentRecord(
            failure_type="service_unhealthy",
            severity="high",
            affected_service="notification-service",
            status="open",
            description="503 on /health/ready",
        )
        db.add(inc)
        db.commit()
        db.refresh(inc)
        inc_id = inc.id
    finally:
        db.close()

    mock_k8s = MagicMock()
    mock_k8s.restart_deployment.return_value = "deployment/notification-service"

    coordinator = RecoveryCoordinator(
        session_factory=SessionLocal,
        k8s_client=mock_k8s,
        policy_config=PolicyConfig(cooldown_seconds=0, max_retries=2, timeout_seconds=5),
        verifier_fn=lambda svc, k8s, timeout_seconds: (False, "Deployment did not become ready"),
    )

    r1 = coordinator.process_incident(inc_id)
    assert r1["outcome"] == "failed"

    r2 = coordinator.process_incident(inc_id)
    assert r2["outcome"] == "failed"

    # Third attempt denied by retry limit
    r3 = coordinator.process_incident(inc_id)
    assert r3["status"] == "skipped"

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

    # Verify probes on all 6 service manifests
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
        inc2 = IncidentRecord(
            failure_type="service_down",
            severity="critical",
            affected_service="auth-service",
            status="open",
            description="repeated incident after restart",
        )
        db.add(inc2)
        db.commit()
        db.refresh(inc2)
        inc2_id = inc2.id
    finally:
        db.close()

    mock_k8s = MagicMock()
    coordinator = RecoveryCoordinator(
        session_factory=SessionLocal,
        k8s_client=mock_k8s,
        policy_config=PolicyConfig(cooldown_seconds=60, max_retries=1, timeout_seconds=5),
        verifier_fn=lambda svc, k8s, timeout_seconds: (True, "ok"),
    )

    res = coordinator.process_incident(inc2_id)
    assert res["status"] == "denied"
    mock_k8s.restart_deployment.assert_not_called()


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
        policy_config=PolicyConfig(cooldown_seconds=60, max_retries=3, min_replicas=1, max_replicas=5),
        verifier_fn=lambda svc, k8s, timeout_seconds: (True, "ok"),
    )

    res = coordinator.process_incident(inc_id)
    assert res["status"] == "denied"
    assert "max_replicas" in res["reason"]
    mock_k8s.scale_deployment.assert_not_called()


def test_grafana_uses_secret_and_coordinator_stays_single_replica():
    grafana_docs = list(yaml.safe_load_all(Path("k8s/monitoring/grafana.yaml").read_text()))
    grafana_dep = next(d for d in grafana_docs if d["kind"] == "Deployment")
    env = {e["name"]: e for e in grafana_dep["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert "valueFrom" in env["GF_SECURITY_ADMIN_USER"]
    assert "valueFrom" in env["GF_SECURITY_ADMIN_PASSWORD"]

    coord_dep = yaml.safe_load(Path("k8s/recovery/deployment.yaml").read_text())
    assert coord_dep["spec"]["replicas"] == 1

"""Tests for Phase 6 Self-Heal Dashboard API and UI."""

import json
import logging
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from backend.api_gateway.main import app
from backend.auth_service.database import SessionLocal
from backend.auth_service.models import User
from backend.dashboard import router as dashboard_router
from backend.observability.incidents import (
    AnomalyFinding,
    EscalationRecord,
    IncidentRecord,
    RecoveryDecisionRecord,
    RecoveryHistory,
)


def _make_token(secret: str, user_id: int = 1, email: str = "sre@example.com", tenant_id: str = "tenant-a") -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {
            "sub": email,
            "user_id": user_id,
            "tenant_id": tenant_id,
            "iat": now,
            "exp": now + timedelta(minutes=30),
        },
        secret,
        algorithm="HS256",
    )


@pytest.fixture
def db_session_factory():
    return SessionLocal


def _ensure_user(db_session_factory, user_id: int, email: str, tenant_id: str | None) -> None:
    db = db_session_factory()
    try:
        u = db.get(User, user_id)
        if u is None:
            u = User(id=user_id, email=email, hashed_password="hashed-test-password", tenant_id=tenant_id)
            db.add(u)
        else:
            u.email = email
            u.tenant_id = tenant_id
        db.commit()
    finally:
        db.close()


@pytest.fixture
def dashboard_client(db_session_factory, monkeypatch):
    secret = "test-dashboard-secret-key-at-least-32-bytes"
    monkeypatch.setenv("JWT_SECRET_KEY", secret)
    monkeypatch.setattr(dashboard_router, "_get_session_factory", lambda: db_session_factory)
    monkeypatch.setattr(dashboard_router, "_collect_prometheus_metrics", lambda svc, prom_url: {
        "cpu_usage_percent": 12.5,
        "memory_rss_bytes": 104857600,
        "http_error_rate": 0.0,
        "request_latency_p95_seconds": 0.04,
        "kafka_consumer_lag": 0,
    })

    # Keep route tests in process while production Recovery Lab requests use the
    # Recovery Coordinator HTTP service.
    from backend.recovery_intelligence.service import execute_approved_decision, run_autonomous_recovery

    monkeypatch.setattr(
        dashboard_router,
        "_run_lab_recovery",
        lambda incident_id, tenant_id, metrics_override=None, app_signals_override=None: run_autonomous_recovery(
            incident_id=incident_id,
            session_factory=db_session_factory,
            coordinator=dashboard_router.RecoveryCoordinator(session_factory=db_session_factory),
            metrics_override=metrics_override,
            app_signals_override=app_signals_override,
        ),
    )
    monkeypatch.setattr(
        dashboard_router,
        "_execute_coordinator_decision",
        lambda decision_id, tenant_id, authorization_token: execute_approved_decision(
            decision_id=decision_id,
            session_factory=db_session_factory,
            coordinator=dashboard_router.RecoveryCoordinator(session_factory=db_session_factory),
            authorization_token=authorization_token,
        ),
    )

    class _FakeHttpResponse:
        status_code = 200
        headers = {"content-type": "application/json"}

        @staticmethod
        def json():
            return {"status": "ready", "dependencies": {"postgres": "ok"}}

    class _FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url):
            return _FakeHttpResponse()

    monkeypatch.setattr(dashboard_router.httpx, "Client", _FakeClient)
    return TestClient(app), secret


def test_dashboard_html_and_auth_required(dashboard_client):
    client, _ = dashboard_client
    html_res = client.get("/dashboard")
    assert html_res.status_code == 200
    assert "Self-Heal" in html_res.text

    for path in [
        "/dashboard/api/overview",
        "/dashboard/api/incidents",
        "/dashboard/api/decisions",
        "/dashboard/api/escalations",
        "/dashboard/api/policies",
    ]:
        res = client.get(path)
        assert res.status_code == 401


def test_dashboard_overview_and_tenant_isolation(dashboard_client, db_session_factory):
    client, secret = dashboard_client
    db = db_session_factory()
    try:
        inc_a = IncidentRecord(
            failure_type="worker_or_process_crash",
            severity="high",
            affected_service="background-job-worker",
            status="resolved",
            tenant_id="tenant-a",
            description="Worker crashed",
        )
        inc_b = IncidentRecord(
            failure_type="database_failure",
            severity="critical",
            affected_service="auth-service",
            status="open",
            tenant_id="tenant-b",
            description="Tenant B DB down",
        )
        db.add_all([inc_a, inc_b])
        db.flush()

        db.add(
            RecoveryHistory(
                incident_id=inc_a.id,
                recovery_action="restart_deployment",
                target_resource="background-job-worker",
                attempt_number=1,
                outcome="success",
                verification_status="verified",
                started_at=datetime.now(timezone.utc),
                completed_at=datetime.now(timezone.utc),
            )
        )
        db.add(
            AnomalyFinding(
                incident_id=inc_a.id,
                affected_service="background-job-worker",
                detector_source="ml_model",
                anomaly_score=0.94,
                is_anomaly=True,
                anomaly_type="worker_or_process_crash",
                detection_latency_ms=2.5,
                tenant_id="tenant-a",
            )
        )
        db.add(
            EscalationRecord(
                incident_id=inc_b.id,
                tenant_id="tenant-b",
                severity="critical",
                team="database",
                target_service="auth-service",
                status="open",
                summary_json=json.dumps({"reason": "DB down"}),
            )
        )
        db.commit()
    finally:
        db.close()

    _ensure_user(db_session_factory, 1, "sre-a@example.com", "tenant-a")
    token_a = _make_token(secret, email="sre-a@example.com", tenant_id="tenant-a")
    headers_a = {"Authorization": f"Bearer {token_a}"}

    overview = client.get("/dashboard/api/overview", headers=headers_a)
    assert overview.status_code == 200
    body = overview.json()
    assert body["tenant_id"] == "tenant-a"
    assert len(body["services"]) == 6
    assert body["stats"]["total_incidents"] == 1
    assert body["stats"]["resolved_incidents"] == 1
    assert body["stats"]["open_escalations"] == 0
    assert body["stats"]["recovery_success_rate"] == 1.0
    assert body["stats"]["anomaly_findings_count"] == 1

    # X-Tenant-ID cannot spoof another tenant's data when JWT has tenant_id
    spoof = client.get(
        "/dashboard/api/escalations",
        headers={"Authorization": f"Bearer {token_a}", "X-Tenant-ID": "tenant-b"},
    )
    assert spoof.status_code == 403

    inc_res = client.get("/dashboard/api/incidents", headers=headers_a)
    assert inc_res.status_code == 200
    assert len(inc_res.json()["incidents"]) == 1
    assert inc_res.json()["incidents"][0]["affected_service"] == "background-job-worker"


def test_dashboard_policy_limits_enforced_and_logged(dashboard_client, db_session_factory, caplog):
    client, secret = dashboard_client
    _ensure_user(db_session_factory, 1, "admin@example.com", "tenant-a")
    token = _make_token(secret, email="admin@example.com", tenant_id="tenant-a")
    headers = {"Authorization": f"Bearer {token}"}

    # Exceeding server max_retries (2) must fail
    bad_retries = client.put(
        "/dashboard/api/policies",
        headers=headers,
        json={
            "autonomy_enabled": True,
            "enabled_pairs": ["worker_or_process_crash:restart_deployment:background-job-worker"],
            "cooldown_seconds": 60,
            "max_retries": 5,
            "max_replicas": 3,
            "kill_switch": False,
        },
    )
    assert bad_retries.status_code == 400

    # Exceeding server max_replicas (5) must fail
    bad_replicas = client.put(
        "/dashboard/api/policies",
        headers=headers,
        json={
            "autonomy_enabled": True,
            "enabled_pairs": [],
            "cooldown_seconds": 60,
            "max_retries": 2,
            "max_replicas": 10,
            "kill_switch": False,
        },
    )
    assert bad_replicas.status_code == 400

    # Unlisted / always-escalate pair must fail
    bad_pair = client.put(
        "/dashboard/api/policies",
        headers=headers,
        json={
            "autonomy_enabled": True,
            "enabled_pairs": ["database_failure:restart_deployment:auth-service"],
            "cooldown_seconds": 60,
            "max_retries": 2,
            "max_replicas": 3,
            "kill_switch": False,
        },
    )
    assert bad_pair.status_code == 400

    # Valid tightening update succeeds and is audit logged
    with caplog.at_level(logging.INFO, logger="api-gateway.dashboard"):
        ok = client.put(
            "/dashboard/api/policies",
            headers=headers,
            json={
                "autonomy_enabled": True,
                "enabled_pairs": ["worker_or_process_crash:restart_deployment:background-job-worker"],
                "cooldown_seconds": 120,
                "max_retries": 1,
                "max_replicas": 3,
                "kill_switch": False,
            },
        )
    assert ok.status_code == 200
    assert ok.json()["max_retries"] == 1
    assert ok.json()["cooldown_seconds"] == 120
    assert "Dashboard autonomy policy updated by admin@example.com" in caplog.text

    fetched = client.get("/dashboard/api/policies", headers=headers)
    assert fetched.status_code == 200
    assert fetched.json()["autonomy_enabled"] is True


def test_dashboard_decision_approve_reject_and_escalation_actions(dashboard_client, db_session_factory, monkeypatch):
    client, secret = dashboard_client
    db = db_session_factory()
    try:
        inc = IncidentRecord(
            failure_type="worker_or_process_crash",
            severity="high",
            affected_service="background-job-worker",
            status="open",
            tenant_id="tenant-a",
        )
        db.add(inc)
        db.flush()

        d1 = RecoveryDecisionRecord(
            incident_id=inc.id,
            target_service="background-job-worker",
            tenant_id="tenant-a",
            recommender_source="rules_fallback",
            evidence_json="{}",
            evidence_fingerprint="fp-ev-1",
            diagnosed_root_cause="worker_or_process_crash",
            recommended_action="restart_deployment",
            confidence=0.85,
            reasoning="Crash detected",
            recommendation_fingerprint="fp-dash-1",
            safety_approved=True,
            approval_status="pending",
            execution_status="not_executed",
        )
        d2 = RecoveryDecisionRecord(
            incident_id=inc.id,
            target_service="background-job-worker",
            tenant_id="tenant-a",
            recommender_source="rules_fallback",
            evidence_json="{}",
            evidence_fingerprint="fp-ev-2",
            diagnosed_root_cause="worker_or_process_crash",
            recommended_action="restart_deployment",
            confidence=0.85,
            reasoning="Crash detected",
            recommendation_fingerprint="fp-dash-2",
            safety_approved=True,
            approval_status="pending",
            execution_status="not_executed",
        )
        esc = EscalationRecord(
            incident_id=inc.id,
            tenant_id="tenant-a",
            severity="high",
            team="platform",
            target_service="background-job-worker",
            status="open",
            summary_json=json.dumps({"reason": "Manual check"}),
        )
        db.add_all([d1, d2, esc])
        db.commit()
        d1_id, d2_id, esc_id = d1.id, d2.id, esc.id
    finally:
        db.close()

    _ensure_user(db_session_factory, 1, "ops@example.com", "tenant-a")
    _ensure_user(db_session_factory, 2, "other@example.com", "tenant-b")
    token_a = _make_token(secret, user_id=1, email="ops@example.com", tenant_id="tenant-a")
    token_b = _make_token(secret, user_id=2, email="other@example.com", tenant_id="tenant-b")
    headers_a = {"Authorization": f"Bearer {token_a}"}
    headers_b = {"Authorization": f"Bearer {token_b}"}

    # Cross-tenant reject blocked
    assert client.post(f"/dashboard/api/decisions/{d1_id}/reject", headers=headers_b).status_code == 403

    # Approve d1 -> returns single-use authorization_token
    app_res = client.post(
        f"/dashboard/api/decisions/{d1_id}/approve",
        headers=headers_a,
        json={"fingerprint": "fp-dash-1"},
    )
    assert app_res.status_code == 200
    auth_token = app_res.json()["authorization_token"]
    assert auth_token

    # Reject d2
    rej_res = client.post(f"/dashboard/api/decisions/{d2_id}/reject", headers=headers_a)
    assert rej_res.status_code == 200
    assert rej_res.json()["approval_status"] == "rejected"

    # Execute d1 through a mocked Recovery Coordinator service response.
    monkeypatch.setattr(
        dashboard_router,
        "_execute_coordinator_decision",
        lambda decision_id, tenant_id, authorization_token=None: {
            "status": "executed",
            "decision_id": decision_id,
            "outcome_verified": True,
        },
    )
    exec_res = client.post(
        f"/dashboard/api/decisions/{d1_id}/execute",
        headers=headers_a,
        json={"fingerprint": "fp-dash-1", "authorization_token": auth_token},
    )
    assert exec_res.status_code == 200
    assert exec_res.json()["outcome_verified"] is True

    # Escalation acknowledge -> assign -> resolve blocked without verified recovery -> succeeds once verified
    assert client.post(f"/dashboard/api/escalations/{esc_id}/acknowledge", headers=headers_a).status_code == 200
    assert client.post(
        f"/dashboard/api/escalations/{esc_id}/assign",
        headers=headers_a,
        json={"assignee": "oncall@example.com"},
    ).status_code == 200
    blocked_esc = client.post(f"/dashboard/api/escalations/{esc_id}/resolve", headers=headers_a)
    assert blocked_esc.status_code == 409

    db = db_session_factory()
    try:
        d1_row = db.get(RecoveryDecisionRecord, d1_id)
        d1_row.outcome_verified = True
        db.commit()
    finally:
        db.close()

    res_esc = client.post(f"/dashboard/api/escalations/{esc_id}/resolve", headers=headers_a)
    assert res_esc.status_code == 200
    assert res_esc.json()["status"] == "resolved"


def test_dashboard_rejects_missing_tenant_claim(dashboard_client):
    client, secret = dashboard_client
    now = datetime.now(timezone.utc)
    token_no_tenant = jwt.encode(
        {"sub": "notenant@example.com", "user_id": 99, "iat": now, "exp": now + timedelta(minutes=30)},
        secret,
        algorithm="HS256",
    )
    res = client.get("/dashboard/api/overview", headers={"Authorization": f"Bearer {token_no_tenant}"})
    assert res.status_code in {401, 403}


def test_registration_ignores_client_tenant_id(db_session_factory):
    from backend.auth_service.main import app as auth_app

    auth_client = TestClient(auth_app)
    res = auth_client.post(
        "/register",
        json={"email": "newuser@example.com", "password": "StrongPassword123!", "tenant_id": "tenant-admin"},
    )
    assert res.status_code == 201
    db = db_session_factory()
    try:
        user = db.query(User).filter(User.email == "newuser@example.com").one()
        assert user.tenant_id is None
    finally:
        db.close()


def test_dashboard_fails_closed_on_missing_null_mismatch_or_db_error(dashboard_client, db_session_factory, monkeypatch):
    client, secret = dashboard_client

    # 1. User does not exist in DB -> 403
    t_missing = _make_token(secret, user_id=9999, email="ghost@example.com", tenant_id="tenant-a")
    assert client.get("/dashboard/api/overview", headers={"Authorization": f"Bearer {t_missing}"}).status_code == 403

    # 2. User exists with NULL/empty tenant_id -> 403
    _ensure_user(db_session_factory, 50, "nulltenant@example.com", None)
    t_null = _make_token(secret, user_id=50, email="nulltenant@example.com", tenant_id="tenant-a")
    assert client.get("/dashboard/api/overview", headers={"Authorization": f"Bearer {t_null}"}).status_code == 403

    # 3. User DB tenant_id differs from JWT tenant_id -> 403
    _ensure_user(db_session_factory, 51, "mismatch@example.com", "tenant-a")
    t_mismatch = _make_token(secret, user_id=51, email="mismatch@example.com", tenant_id="tenant-b")
    assert client.get("/dashboard/api/overview", headers={"Authorization": f"Bearer {t_mismatch}"}).status_code == 403

    # 4. DB verification failure must fail closed (503), never grant access
    monkeypatch.setattr(dashboard_router, "_get_session_factory", lambda: (_ for _ in ()).throw(RuntimeError("db down")))
    t_valid = _make_token(secret, user_id=51, email="mismatch@example.com", tenant_id="tenant-a")
    assert client.get("/dashboard/api/overview", headers={"Authorization": f"Bearer {t_valid}"}).status_code == 503


def test_dashboard_history_and_recovery_lab(dashboard_client, db_session_factory, monkeypatch):
    client, secret = dashboard_client
    _ensure_user(db_session_factory, 1, "lab@example.com", "tenant-a")
    token = _make_token(secret, user_id=1, email="lab@example.com", tenant_id="tenant-a")
    headers = {"Authorization": f"Bearer {token}"}

    # History endpoint returns tenant-scoped recovery history
    hist_res = client.get("/dashboard/api/history", headers=headers)
    assert hist_res.status_code == 200
    assert "history" in hist_res.json()

    # Lab status works
    status_res = client.get("/dashboard/api/lab/status", headers=headers)
    assert status_res.status_code == 200
    assert "worker_crash" in status_res.json()["scenarios"]

    # Lab trigger blocked in production
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("FAILURE_SIMULATION_ENABLED", "true")
    prod_res = client.post(
        "/dashboard/api/lab/trigger",
        headers=headers,
        json={"scenario": "postgres_failure", "duration_seconds": 10, "auto_recover": True},
    )
    assert prod_res.status_code == 403

    # Lab trigger works in testing and escalates postgres_failure safely
    monkeypatch.setenv("APP_ENV", "testing")
    monkeypatch.setenv("FAILURE_SIMULATION_ENABLED", "true")
    trig_res = client.post(
        "/dashboard/api/lab/trigger",
        headers=headers,
        json={"scenario": "postgres_failure", "duration_seconds": 10, "auto_recover": True},
    )
    assert trig_res.status_code == 200
    body = trig_res.json()
    assert body["scenario"] == "postgres_failure"
    assert body["recovery_pipeline"]["status"] == "escalated"

    # Lab restore clears active simulations
    res_restore = client.post("/dashboard/api/lab/restore", headers=headers)
    assert res_restore.status_code == 200
    assert res_restore.json()["status"] == "restored"


def test_lab_recovery_request_is_sent_to_coordinator_service(monkeypatch):
    calls = []

    class _Response:
        def raise_for_status(self):
            pass

        @staticmethod
        def json():
            return {"status": "escalated"}

    monkeypatch.setenv("RECOVERY_COORDINATOR_URL", "http://coordinator:8000/")
    monkeypatch.setenv("SERVICE_API_KEY", "internal-test-key")
    monkeypatch.setattr(dashboard_router.httpx, "post", lambda *a, **kw: (calls.append((a, kw)) or _Response()))

    result = dashboard_router._run_lab_recovery(
        42,
        "tenant-a",
        metrics_override={"http_error_rate": 0.5},
        app_signals_override={"postgres_healthy": False},
    )

    assert result == {"status": "escalated"}
    assert calls[0][0][0] == "http://coordinator:8000/internal/lab/recover"
    assert calls[0][1]["headers"] == {"X-Service-Token": "internal-test-key"}
    assert calls[0][1]["timeout"] > 65
    assert calls[0][1]["json"] == {
        "incident_id": 42,
        "tenant_id": "tenant-a",
        "metrics_override": {"http_error_rate": 0.5},
        "app_signals_override": {"postgres_healthy": False},
    }


def test_coordinator_request_rejects_invalid_service_key_encoding(monkeypatch):
    monkeypatch.setenv("SERVICE_API_KEY", "bad\ufffdkey")
    monkeypatch.setenv("JWT_SECRET_KEY", "valid-looking-fallback-that-must-not-be-used")
    called = []
    monkeypatch.setattr(dashboard_router.httpx, "post", lambda *a, **kw: called.append((a, kw)))

    with pytest.raises(HTTPException) as exc:
        dashboard_router._run_lab_recovery(42, "tenant-a")
    assert exc.value.status_code == 503
    assert "invalid encoding" in exc.value.detail
    assert called == []


def test_coordinator_request_reports_missing_service_key_without_fallback(monkeypatch):
    monkeypatch.delenv("SERVICE_API_KEY", raising=False)
    monkeypatch.setenv("JWT_SECRET_KEY", "jwt-secret-is-not-an-internal-service-key")
    called = []
    monkeypatch.setattr(dashboard_router.httpx, "post", lambda *a, **kw: called.append((a, kw)))

    with pytest.raises(HTTPException) as exc:
        dashboard_router._run_lab_recovery(42, "tenant-a")
    assert exc.value.status_code == 503
    assert "credentials are not configured" in exc.value.detail
    assert called == []


def test_lab_worker_crash_2_replicas_recommends_restart_pod_vs_1_replica_escalates(dashboard_client, db_session_factory, monkeypatch):
    from backend.observability import health
    from backend.recovery_intelligence import evidence as ev_mod

    client, secret = dashboard_client
    _ensure_user(db_session_factory, 1, "lab2@example.com", "tenant-a")
    token = _make_token(secret, user_id=1, email="lab2@example.com", tenant_id="tenant-a")
    headers = {"Authorization": f"Bearer {token}"}

    monkeypatch.setenv("APP_ENV", "testing")
    monkeypatch.setenv("FAILURE_SIMULATION_ENABLED", "true")
    monkeypatch.setattr(health, "check_redis", lambda: "healthy")
    monkeypatch.setattr(ev_mod, "_check_kafka_tcp", lambda: True)

    expired = []
    monkeypatch.setattr(health, "expire_worker_heartbeat", lambda name, instance_id=None: expired.append(instance_id))

    # Case A: 2 worker replicas -> crashing worker-1 leaves worker-2 healthy -> recommends restart_pod
    def _hb_two(name):
        if "worker-1" in expired:
            return {"status": "degraded", "healthy_workers": ["worker-2"], "stale_workers": ["worker-1"]}
        return {"status": "healthy", "healthy_workers": ["worker-1", "worker-2"], "stale_workers": []}

    monkeypatch.setattr(health, "check_worker_heartbeats", _hb_two)
    res_2 = client.post(
        "/dashboard/api/lab/trigger",
        headers=headers,
        json={"scenario": "worker_crash", "duration_seconds": 15, "auto_recover": False},
    )
    assert res_2.status_code == 200
    body_2 = res_2.json()
    assert body_2["worker_heartbeats"]["healthy_workers"] == ["worker-2"]
    assert body_2["recovery_pipeline"]["recommended_action"] == "restart_pod"
    assert body_2["recovery_pipeline"]["safety_approved"] is True

    # Case B: 1 worker replica -> crashing worker-only leaves 0 healthy -> escalates (unknown), never deletes sole worker
    expired.clear()

    def _hb_one(name):
        if "worker-only" in expired:
            return {"status": "unhealthy", "healthy_workers": [], "stale_workers": ["worker-only"]}
        return {"status": "healthy", "healthy_workers": ["worker-only"], "stale_workers": []}

    monkeypatch.setattr(health, "check_worker_heartbeats", _hb_one)
    res_1 = client.post(
        "/dashboard/api/lab/trigger",
        headers=headers,
        json={"scenario": "worker_crash", "duration_seconds": 15, "auto_recover": False},
    )
    assert res_1.status_code == 200
    body_1 = res_1.json()
    assert body_1["worker_heartbeats"]["healthy_workers"] == []
    assert body_1["recovery_pipeline"]["recommended_action"] == "unknown"
    assert body_1["recovery_pipeline"]["safety_approved"] is False


def test_lab_worker_crash_auto_recover_executes_when_restricted_autonomy_enabled(dashboard_client, db_session_factory, monkeypatch):
    from backend.observability import health
    from backend.recovery_intelligence import evidence as ev_mod
    from backend.recovery_intelligence import service as svc_mod

    client, secret = dashboard_client
    _ensure_user(db_session_factory, 1, "lab3@example.com", "tenant-a")
    token = _make_token(secret, user_id=1, email="lab3@example.com", tenant_id="tenant-a")
    headers = {"Authorization": f"Bearer {token}"}

    monkeypatch.setenv("APP_ENV", "testing")
    monkeypatch.setenv("FAILURE_SIMULATION_ENABLED", "true")
    monkeypatch.setenv("AUTONOMY_ENABLED", "true")
    monkeypatch.setenv("AUTONOMOUS_ENABLED_PAIRS", "worker_or_process_crash:restart_pod:background-job-worker")

    monkeypatch.setattr(health, "check_redis", lambda: "healthy")
    monkeypatch.setattr(ev_mod, "_check_kafka_tcp", lambda: True)

    expired = []
    monkeypatch.setattr(health, "expire_worker_heartbeat", lambda name, instance_id=None: expired.append(instance_id))

    def _hb_two(name):
        if "worker-1" in expired:
            return {"status": "degraded", "healthy_workers": ["worker-2"], "stale_workers": ["worker-1"]}
        return {"status": "healthy", "healthy_workers": ["worker-1", "worker-2"], "stale_workers": []}

    monkeypatch.setattr(health, "check_worker_heartbeats", _hb_two)
    monkeypatch.setattr(
        ev_mod,
        "_collect_app_signals",
        lambda db: {
            "postgres_healthy": True,
            "redis_healthy": True,
            "kafka_healthy": True,
            "db_connections_pct": 20.0,
            "worker_heartbeats": _hb_two("background-job-worker"),
            "worker_heartbeats_healthy": "worker-1" not in expired,
            "canary_job_completed": True,
            "duplicate_job_executions": 0,
        },
    )

    class _FakeK8s:
        def _ensure_clients(self):
            pass

        def restart_pod(self, deployment_name, stale_instances=None, timeout_seconds=60):
            return f"pod/{stale_instances[0]}" if stale_instances else "pod/worker-1"

        def wait_for_deployment_ready(self, deployment_name, timeout_seconds=60):
            return True

    from backend.recovery_coordinator.coordinator import RecoveryCoordinator as _RC
    from backend.recovery_coordinator.policies import PolicyConfig
    monkeypatch.setattr(
        dashboard_router,
        "RecoveryCoordinator",
        lambda session_factory: _RC(
            session_factory=session_factory,
            k8s_client=_FakeK8s(),
            policy_config=PolicyConfig(cooldown_seconds=0, max_retries=2),
            verifier_fn=lambda *a, **kw: (True, "ready"),
        ),
    )

    # 1. Worker crash with healthy replica -> autonomous_executed
    res = client.post(
        "/dashboard/api/lab/trigger",
        headers=headers,
        json={"scenario": "worker_crash", "duration_seconds": 15, "auto_recover": True},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["recovery_pipeline"]["status"] == "autonomous_executed"
    assert body["recovery_pipeline"]["risk_level"] == "low"

    # 2. Non-worker fault (postgres_failure) still escalates even with AUTONOMY_ENABLED=true
    res_pg = client.post(
        "/dashboard/api/lab/trigger",
        headers=headers,
        json={"scenario": "postgres_failure", "duration_seconds": 15, "auto_recover": True},
    )
    assert res_pg.status_code == 200
    assert res_pg.json()["recovery_pipeline"]["status"] == "escalated"


def test_dashboard_redesign_public_health_and_monitoring(dashboard_client, db_session_factory, monkeypatch):
    client, secret = dashboard_client

    # Public HTML contains redesigned landing screen + exactly 6 main nav sections
    html = client.get("/dashboard").text
    assert "Intelligent. Autonomous." in html
    assert "Detect · Diagnose · Recover · Verify" in html
    for section in ("Overview", "Monitoring", "Services", "Incidents &amp; Recovery", "Recovery Lab", "Policies &amp; Settings"):
        assert section in html

    # Unauthenticated public-health returns aggregate status only
    pub = client.get("/dashboard/api/public-health")
    assert pub.status_code == 200
    pub_body = pub.json()
    assert pub_body["status"] in {"online", "degraded", "offline"}
    assert pub_body["total_count"] == 6
    assert "tenant_id" not in pub_body

    # /api/monitoring requires authentication
    assert client.get("/dashboard/api/monitoring?range=1h").status_code == 401

    # Seed tenant user and test /api/monitoring with unreachable Prometheus (no fabricated data)
    from backend.auth_service.models import User
    with db_session_factory() as db:
        u = User(email="mon@example.com", hashed_password="x", tenant_id="tenant-mon")
        db.add(u)
        db.commit()
        db.refresh(u)
        uid = u.id
    headers = {"Authorization": f"Bearer {_make_token(secret, uid, 'mon@example.com', 'tenant-mon')}"}

    monkeypatch.setenv("PROMETHEUS_URL", "http://127.0.0.1:1")
    import httpx as _httpx
    class _FailingClient:
        def __init__(self, *a, **kw): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def get(self, *a, **kw): raise _httpx.ConnectError("unreachable")
    monkeypatch.setattr(dashboard_router.httpx, "Client", _FailingClient)
    mon = client.get("/dashboard/api/monitoring?range=6h", headers=headers)
    assert mon.status_code == 200
    body = mon.json()
    assert body["range"] == "6h"
    assert body["prometheus_available"] is False
    assert all(v == [] for v in body["series"].values())
    assert body["alerts"] == []


def test_escalation_hitl_detail_investigate_remediate_and_audit(dashboard_client, db_session_factory):
    client, secret = dashboard_client
    from backend.auth_service.models import User
    from backend.observability.incidents import (
        EscalationRecord,
        IncidentRecord,
        RecoveryDecisionRecord,
    )
    from backend.recovery_intelligence.escalation import create_escalation

    with db_session_factory() as db:
        ua = User(email="ops@example.com", hashed_password="x", tenant_id="tenant-ops")
        ub = User(email="other@example.com", hashed_password="x", tenant_id="tenant-other")
        db.add_all([ua, ub])
        db.commit()
        db.refresh(ua)
        db.refresh(ub)
        inc = IncidentRecord(
            tenant_id="tenant-ops",
            failure_type="database_saturation",
            severity="high",
            affected_service="db",
            status="open",
        )
        db.add(inc)
        db.commit()
        db.refresh(inc)
        rej = RecoveryDecisionRecord(
            tenant_id="tenant-ops",
            incident_id=inc.id,
            recommender_source="llm",
            model_name="gpt-4o-mini",
            evidence_json="{}",
            evidence_fingerprint="fp-e",
            diagnosed_root_cause="insufficient_evidence",
            recommended_action="unknown",
            target_service="db",
            confidence=0.0,
            reasoning="LLM_API_KEY is not configured; escalating",
            recommendation_fingerprint="rec-rej",
            safety_approved=False,
            approval_status="pending",
        )
        db.add(rej)
        db.commit()
        db.refresh(rej)
        inc_id, rej_id, ua_id, ub_id = inc.id, rej.id, ua.id, ub.id

    esc = create_escalation(
        incident_id=inc_id,
        session_factory=db_session_factory,
        reason="Insufficient evidence",
        diagnosed_root_cause="insufficient_evidence",
        decision_id=rej_id,
        tenant_id="tenant-ops",
    )
    assert esc.notification_status == "unconfigured"

    h_ops = {"Authorization": f"Bearer {_make_token(secret, ua_id, 'ops@example.com', 'tenant-ops')}"}
    h_other = {"Authorization": f"Bearer {_make_token(secret, ub_id, 'other@example.com', 'tenant-other')}"}

    # Cross-tenant isolation
    assert client.get(f"/dashboard/api/escalations/{esc.id}", headers=h_other).status_code == 403
    assert client.post(f"/dashboard/api/escalations/{esc.id}/investigate", headers=h_other, json={"status": "investigating"}).status_code == 403

    # Detail view includes incident, unconfigured notification status, and audit trail
    det = client.get(f"/dashboard/api/escalations/{esc.id}", headers=h_ops)
    assert det.status_code == 200
    dbody = det.json()
    assert dbody["escalation"]["notification_status"] == "unconfigured"
    assert dbody["incident"]["id"] == inc_id
    assert {a["event_type"] for a in dbody["audit_logs"]} >= {"created", "notification_dispatch"}

    # Investigate updates status and appends audit record
    inv = client.post(
        f"/dashboard/api/escalations/{esc.id}/investigate",
        headers=h_ops,
        json={"status": "investigating", "note": "Checking DB locks"},
    )
    assert inv.status_code == 200
    assert inv.json()["status"] == "investigating"

    # Safety-rejected decision cannot be remediated
    rem = client.post(
        f"/dashboard/api/escalations/{esc.id}/remediate",
        headers=h_ops,
        json={"decision_id": rej_id, "fingerprint": "rec-rej", "authorization_token": "tok"},
    )
    assert rem.status_code == 403

    # Cannot resolve before verified recovery
    assert client.post(f"/dashboard/api/escalations/{esc.id}/resolve", headers=h_ops, json={"note": "done"}).status_code == 409

    # After incident verification, resolve persists note and full audit trail
    with db_session_factory() as db:
        i = db.get(IncidentRecord, inc_id)
        i.status = "resolved"
        verified_decision = db.get(RecoveryDecisionRecord, rej_id)
        verified_decision.outcome_verified = True
        verified_decision.app_verification_status = "passed"
        verified_decision.app_verification_json = '{"verified": true, "status": "passed"}'
        db.commit()
    res = client.post(
        f"/dashboard/api/escalations/{esc.id}/resolve",
        headers=h_ops,
        json={"note": "Verified DB healthy"},
    )
    assert res.status_code == 200
    assert res.json()["human_verification_status"] == "passed"

    final_det = client.get(f"/dashboard/api/escalations/{esc.id}", headers=h_ops).json()
    events = [a["event_type"] for a in final_det["audit_logs"]]
    assert "investigation_updated" in events
    assert "resolved" in events
    assert any("Verified DB healthy" in (a["details"] or "") for a in final_det["audit_logs"])


def test_dashboard_improvements_telemetry_worker_accounting_cooldown_and_policies(dashboard_client, db_session_factory):
    client, secret = dashboard_client
    from datetime import datetime, timezone
    from sqlalchemy import select
    from backend.auth_service.models import User
    from backend.dashboard.router import _summarize_recovery_error
    from backend.observability.incidents import (
        EscalationRecord,
        IncidentRecord,
        RecoveryDecisionRecord,
        RecoveryHistory,
    )
    from backend.recovery_intelligence.evidence import _collect_prometheus_metrics
    from backend.recovery_intelligence.service import run_autonomous_recovery

    # 1. Error summary preserves concise RBAC message
    assert _summarize_recovery_error('(403) Reason: Forbidden deployments.apps "background-job-worker"') == "Kubernetes RBAC denied access (403)"

    # 2. Consistent PromQL error-rate formula (0 only when requests exist, never fabricated)
    import inspect
    src = inspect.getsource(_collect_prometheus_metrics)
    assert "0 * sum(rate(http_requests_total" in src

    with db_session_factory() as db:
        u = User(email="imp@example.com", hashed_password="x", tenant_id="tenant-imp")
        db.add(u)
        db.commit()
        db.refresh(u)
        uid = u.id

        inc_ok = IncidentRecord(
            tenant_id="tenant-imp",
            failure_type="worker_or_process_crash",
            severity="high",
            affected_service="background-job-worker",
            status="resolved",
            detected_at=datetime.now(timezone.utc),
            resolved_at=datetime.now(timezone.utc),
        )
        inc_fail = IncidentRecord(
            tenant_id="tenant-imp",
            failure_type="worker_or_process_crash",
            severity="high",
            affected_service="background-job-worker",
            status="failed",
            detected_at=datetime.now(timezone.utc),
        )
        db.add_all([inc_ok, inc_fail])
        db.commit()
        db.refresh(inc_ok)
        db.refresh(inc_fail)

        db.add_all([
            RecoveryHistory(
                incident_id=inc_ok.id,
                recovery_action="restart_pod",
                attempt_number=1,
                outcome="success",
                verification_status="passed",
                details="ok",
            ),
            RecoveryHistory(
                incident_id=inc_fail.id,
                recovery_action="restart_pod",
                attempt_number=1,
                outcome="failed",
                verification_status="failed",
                details='(403) Reason: Forbidden deployments.apps "background-job-worker"',
            ),
            RecoveryDecisionRecord(
                tenant_id="tenant-imp",
                incident_id=inc_ok.id,
                recommender_source="rule_based",
                evidence_json="{}",
                evidence_fingerprint="fp-ok",
                diagnosed_root_cause="worker_or_process_crash",
                recommended_action="restart_pod",
                target_service="background-job-worker",
                confidence=0.9,
                reasoning="ok",
                recommendation_fingerprint="rec-ok",
                safety_approved=True,
                approval_status="approved",
                execution_status="success",
                app_verification_status="passed",
                outcome_verified=True,
            ),
        ])
        db.commit()
        inc_ok_id = inc_ok.id

    headers = {"Authorization": f"Bearer {_make_token(secret, uid, 'imp@example.com', 'tenant-imp')}"}

    # 3. Overview exposes worker sub-component separately and distinct recovery accounting
    ov = client.get("/dashboard/api/overview", headers=headers)
    assert ov.status_code == 200
    body = ov.json()
    assert len(body["services"]) == 6
    assert body["worker"]["component"] == "background-job-worker"
    assert body["worker"]["parent_service"] == "background-job-service"
    assert body["metric_window"] == "5m"
    assert body["stats"]["successful_executions"] == 1
    assert body["stats"]["failed_executions"] == 1
    assert body["stats"]["verified_passed"] == 1
    assert body["stats"]["verified_failed"] == 1

    # 4. Recovery History preserves full details and adds concise error_summary
    hist = client.get("/dashboard/api/history", headers=headers).json()["history"]
    rbac_row = next(h for h in hist if h["outcome"] == "failed")
    assert rbac_row["error_summary"] == "Kubernetes RBAC denied access (403)"
    assert "(403)" in rbac_row["details"]

    # 5. Policies returns allowed_policy_pairs table and server_limits
    pol = client.get("/dashboard/api/policies", headers=headers).json()
    assert isinstance(pol["allowed_policy_pairs"], list)
    assert "server_limits" in pol

    # 6. Duplicate cooldown rejection on already resolved+verified incident does NOT escalate
    from unittest.mock import patch
    fake_dec = RecoveryDecisionRecord(
        id=99999,
        incident_id=inc_ok_id,
        tenant_id="tenant-imp",
        recommender_source="rule_based",
        evidence_json="{}",
        evidence_fingerprint="fp-dup",
        diagnosed_root_cause="worker_or_process_crash",
        recommended_action="restart_pod",
        target_service="background-job-worker",
        confidence=0.9,
        reasoning="dup",
        recommendation_fingerprint="rec-dup",
        safety_approved=False,
        safety_reasons_json='["Coordinator policy rejected: Cooldown active (50s remaining)"]',
        approval_status="pending",
    )
    class _FakeCoord:
        policy_config = type("C", (), {"cooldown_seconds": 60, "max_retries": 2})()
        k8s_client = None
    with patch("backend.recovery_intelligence.service.recommend_for_incident", return_value=fake_dec):
        res = run_autonomous_recovery(
            incident_id=inc_ok_id,
            session_factory=db_session_factory,
            coordinator=_FakeCoord(),
        )
    assert res["status"] == "skipped_duplicate_cooldown"
    with db_session_factory() as db:
        assert db.scalars(select(EscalationRecord).where(EscalationRecord.incident_id == inc_ok_id)).all() == []


def test_api_gateway_http_500_simulation_generates_real_500_and_metrics(monkeypatch, dashboard_client, db_session_factory):
    """api_gateway_http_500 must emit real HTTP 500 responses through the gateway proxy
    and record http_errors_total metrics + measured_http_error_rate."""
    from fastapi.testclient import TestClient
    from sqlalchemy import select
    from backend.api_gateway import main as gw_main
    from backend.auth_service.models import User
    from backend.failure_simulator import simulator as sim_mod
    from backend.observability import metrics as obs_metrics
    from backend.observability.incidents import AnomalyFinding, IncidentRecord

    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("FAILURE_SIMULATION_ENABLED", "true")
    monkeypatch.setattr(sim_mod, "_get_redis_client", lambda: None)
    sim_mod.clear_all_simulations(session_factory=db_session_factory)

    # 1. Verify gateway proxy itself returns real HTTP 500 and increments http_errors_total
    sim_mod.start_simulation("api-gateway", "http_500", duration_seconds=15, session_factory=db_session_factory)
    gw_client = TestClient(gw_main.app)
    r500 = gw_client.get("/auth/health")
    assert r500.status_code == 500
    metrics_text = gw_client.get("/metrics").text
    assert 'http_errors_total{method="GET",path="/{service}/{path:path}",service="api-gateway",status_code="500"}' in metrics_text

    # 2. Verify Recovery Lab trigger probes gateway and detects real HTTP error rate
    client, secret = dashboard_client
    with db_session_factory() as db:
        u = User(email="lab500@example.com", hashed_password="x", tenant_id="tenant-500")
        db.add(u)
        db.commit()
        db.refresh(u)
        uid = u.id
    headers = {"Authorization": f"Bearer {_make_token(secret, uid, 'lab500@example.com', 'tenant-500')}"}

    class _Proxy500Client:
        def __init__(self, *a, **kw): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def get(self, url):
            return gw_client.get("/auth/health")

    monkeypatch.setattr(dashboard_router.httpx, "Client", _Proxy500Client)
    res = client.post(
        "/dashboard/api/lab/trigger",
        headers=headers,
        json={"scenario": "api_gateway_http_500", "duration_seconds": 15, "auto_recover": True},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["http_probe"]["http_5xx_count"] == 5
    assert body["http_probe"]["measured_http_error_rate"] == 1.0
    # Safety rules remain intact: api-gateway HTTP 500 is NOT autonomously restarted
    assert body["recovery_pipeline"]["status"] == "escalated"

    inc_id = body["simulation"]["incident_id"]
    with db_session_factory() as db:
        anoms = db.scalars(select(AnomalyFinding).where(AnomalyFinding.incident_id == inc_id)).all()
    assert any(a.is_anomaly and a.anomaly_type == "high_http_error_rate" for a in anoms)
    sim_mod.clear_all_simulations(session_factory=db_session_factory)


def test_api_gateway_latency_simulation_generates_real_latency_and_detection(monkeypatch, dashboard_client, db_session_factory):
    """api_gateway_latency must send real proxied requests experiencing simulated delay,
    record measurable p95 latency, detect high_latency anomaly, and escalate safely."""
    import time as _time
    from fastapi.testclient import TestClient
    from sqlalchemy import select
    from backend.api_gateway import main as gw_main
    from backend.auth_service.models import User
    from backend.failure_simulator import simulator as sim_mod
    from backend.observability.incidents import AnomalyFinding

    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("FAILURE_SIMULATION_ENABLED", "true")
    monkeypatch.setattr(sim_mod, "_get_redis_client", lambda: None)
    sim_mod.clear_all_simulations(session_factory=db_session_factory)

    gw_client = TestClient(gw_main.app)

    # Mock upstream auth-service HTTP call so the only delay comes from forward_request's latency simulation
    import httpx as _httpx

    class _FastUpstreamResponse:
        status_code = 200
        headers = _httpx.Headers({"content-type": "application/json"})
        content = b'{"status":"healthy"}'

    async def _fast_request(*a, **kw):
        return _FastUpstreamResponse()

    monkeypatch.setattr(gw_main.app.state, "http_client", type("C", (), {"request": _fast_request})(), raising=False)

    # Verify gateway proxy applies artificial delay (~1.1s here) and observes duration in metrics
    sim_mod.start_simulation(
        "api-gateway", "latency", duration_seconds=15, params={"latency_ms": 1100}, session_factory=db_session_factory
    )
    t0 = _time.perf_counter()
    rlat = gw_client.get("/auth/health")
    elapsed = _time.perf_counter() - t0
    assert rlat.status_code == 200
    assert elapsed >= 1.0
    metrics_text = gw_client.get("/metrics").text
    assert 'http_request_duration_seconds_bucket{le="2.5",method="GET",path="/{service}/{path:path}",service="api-gateway"}' in metrics_text

    # Verify Recovery Lab trigger probes gateway, measures real p95 >= 1.0s, and flags high_latency
    client, secret = dashboard_client
    with db_session_factory() as db:
        u = User(email="lablat@example.com", hashed_password="x", tenant_id="tenant-lat")
        db.add(u)
        db.commit()
        db.refresh(u)
        uid = u.id
    headers = {"Authorization": f"Bearer {_make_token(secret, uid, 'lablat@example.com', 'tenant-lat')}"}

    class _ProxyLatencyClient:
        def __init__(self, *a, **kw): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def get(self, url):
            return gw_client.get("/auth/health")

    monkeypatch.setattr(dashboard_router.httpx, "Client", _ProxyLatencyClient)
    res = client.post(
        "/dashboard/api/lab/trigger",
        headers=headers,
        json={"scenario": "api_gateway_latency", "duration_seconds": 15, "auto_recover": True},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["http_probe"]["requests"] == 3
    assert body["http_probe"]["measured_p95_latency_seconds"] >= 1.0
    assert len(body["http_probe"]["latencies_ms"]) == 3
    # Safety rules preserved: api-gateway high latency escalates, never restarts autonomously
    assert body["recovery_pipeline"]["status"] == "escalated"

    inc_id = body["simulation"]["incident_id"]
    with db_session_factory() as db:
        anoms = db.scalars(select(AnomalyFinding).where(AnomalyFinding.incident_id == inc_id)).all()
    assert any(a.is_anomaly and a.anomaly_type == "high_latency" for a in anoms)
    sim_mod.clear_all_simulations(session_factory=db_session_factory)


def test_kafka_lag_simulation_creates_measurable_lag_and_detection(monkeypatch, dashboard_client, db_session_factory):
    """kafka_lag must publish probe messages while consumption is interrupted, measure real
    Kafka offset lag, pass it into detection to flag kafka_consumer_lag, and escalate safely."""
    import sys
    import types
    from sqlalchemy import select
    from backend.auth_service.models import User
    from backend.failure_simulator import simulator as sim_mod
    from backend.observability.incidents import AnomalyFinding

    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("FAILURE_SIMULATION_ENABLED", "true")
    monkeypatch.setattr(sim_mod, "_get_redis_client", lambda: None)
    sim_mod.clear_all_simulations(session_factory=db_session_factory)

    state = {"committed": 10, "end": 10, "sent": 0}

    class _FakeTP:
        def __init__(self, topic, partition):
            self.topic = topic
            self.partition = partition

    class _FakeProducer:
        def __init__(self, *a, **kw): pass
        def send(self, topic, value):
            state["sent"] += 1
            state["end"] += 1
        def flush(self, timeout=5): pass
        def close(self): pass

    class _FakeConsumer:
        def __init__(self, *a, **kw): pass
        def partitions_for_topic(self, topic):
            return {0}
        def end_offsets(self, tps):
            return {tp: state["end"] for tp in tps}
        def committed(self, tp):
            return state["committed"]
        def close(self): pass

    fake_kafka = types.ModuleType("kafka")
    fake_kafka.KafkaProducer = _FakeProducer
    fake_kafka.KafkaConsumer = _FakeConsumer
    fake_kafka.TopicPartition = _FakeTP
    monkeypatch.setitem(sys.modules, "kafka", fake_kafka)

    client, secret = dashboard_client
    with db_session_factory() as db:
        u = User(email="labkafka@example.com", hashed_password="x", tenant_id="tenant-kafka")
        db.add(u)
        db.commit()
        db.refresh(u)
        uid = u.id
    headers = {"Authorization": f"Bearer {_make_token(secret, uid, 'labkafka@example.com', 'tenant-kafka')}"}

    res = client.post(
        "/dashboard/api/lab/trigger",
        headers=headers,
        json={"scenario": "kafka_lag", "duration_seconds": 15, "auto_recover": True},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["kafka_probe"]["published_messages"] == 120
    assert body["kafka_probe"]["measured_kafka_consumer_lag"] == 120
    # Safety rules preserved: kafka backlog escalates, never restarts autonomously
    assert body["recovery_pipeline"]["status"] == "escalated"

    inc_id = body["simulation"]["incident_id"]
    with db_session_factory() as db:
        anoms = db.scalars(select(AnomalyFinding).where(AnomalyFinding.incident_id == inc_id)).all()
    assert any(a.is_anomaly and a.anomaly_type == "kafka_consumer_lag" for a in anoms)
    sim_mod.clear_all_simulations(session_factory=db_session_factory)


def test_postgres_failure_and_integration_429_simulations_detect_and_restore(monkeypatch, dashboard_client, db_session_factory):
    """postgres_failure must detect database_connection_failure/saturation and escalate;
    integration_rate_limit must emit real HTTP 429, detect external_api_failures/http_error_rate,
    escalate safely, and restore cleanly."""
    from fastapi.testclient import TestClient
    from sqlalchemy import select
    from backend.auth_service.models import User
    from backend.failure_simulator import simulator as sim_mod
    from backend.integration_service import main as int_main
    from backend.observability.incidents import AnomalyFinding

    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("FAILURE_SIMULATION_ENABLED", "true")
    monkeypatch.setattr(sim_mod, "_get_redis_client", lambda: None)
    sim_mod.clear_all_simulations(session_factory=db_session_factory)

    client, secret = dashboard_client
    with db_session_factory() as db:
        u = User(email="lab3@example.com", hashed_password="x", tenant_id="tenant-lab3")
        db.add(u)
        db.commit()
        db.refresh(u)
        uid = u.id
    headers = {"Authorization": f"Bearer {_make_token(secret, uid, 'lab3@example.com', 'tenant-lab3')}"}

    # 1. postgres_failure: auth-service /health returns 503 during postgres simulation
    class _Pg503Client:
        def __init__(self, *a, **kw): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def get(self, url):
            return type("R", (), {"status_code": 503})()

    monkeypatch.setattr(dashboard_router.httpx, "Client", _Pg503Client)
    r_pg = client.post(
        "/dashboard/api/lab/trigger",
        headers=headers,
        json={"scenario": "postgres_failure", "duration_seconds": 15, "auto_recover": True},
    )
    assert r_pg.status_code == 200
    pg_body = r_pg.json()
    assert pg_body["postgres_probe"]["failure_count"] == 3
    assert pg_body["postgres_probe"]["postgres_healthy"] is False
    assert pg_body["recovery_pipeline"]["status"] == "escalated"
    pg_inc_id = pg_body["simulation"]["incident_id"]
    with db_session_factory() as db:
        pg_anoms = db.scalars(select(AnomalyFinding).where(AnomalyFinding.incident_id == pg_inc_id)).all()
    assert any(a.is_anomaly and a.anomaly_type in {"database_connection_failure", "database_saturation", "high_http_error_rate"} for a in pg_anoms)

    # 2. integration_rate_limit: /simulation/probe emits real HTTP 429
    int_client = TestClient(int_main.app)

    class _Int429Client:
        def __init__(self, *a, **kw): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def get(self, url):
            return int_client.get("/simulation/probe")

    monkeypatch.setattr(dashboard_router.httpx, "Client", _Int429Client)
    r_int = client.post(
        "/dashboard/api/lab/trigger",
        headers=headers,
        json={"scenario": "integration_rate_limit", "duration_seconds": 15, "auto_recover": True},
    )
    assert r_int.status_code == 200
    int_body = r_int.json()
    assert int_body["integration_probe"]["http_429_count"] == 5
    assert int_body["integration_probe"]["measured_http_error_rate"] == 1.0
    assert int_body["integration_probe"]["measured_external_api_failure_rate"] == 1.0
    assert int_body["recovery_pipeline"]["status"] == "escalated"
    int_inc_id = int_body["simulation"]["incident_id"]
    with db_session_factory() as db:
        int_anoms = db.scalars(select(AnomalyFinding).where(AnomalyFinding.incident_id == int_inc_id)).all()
    assert any(a.is_anomaly and a.anomaly_type in {"external_api_failures", "high_http_error_rate"} for a in int_anoms)

    # 3. Restore clears all simulations and probe returns 200 healthy again
    r_rest = client.post("/dashboard/api/lab/restore", headers=headers)
    assert r_rest.status_code == 200
    assert r_rest.json()["status"] == "restored"
    assert int_client.get("/simulation/probe").status_code == 200


def test_live_system_story_api_and_ui(dashboard_client, db_session_factory):
    from datetime import datetime, timedelta, timezone
    from backend.auth_service.models import User
    from backend.observability.incidents import (
        AnomalyFinding,
        IncidentRecord,
        RecoveryDecisionRecord,
        RecoveryHistory,
    )

    client, secret = dashboard_client
    assert client.get("/dashboard/api/story").status_code == 401

    html = client.get("/dashboard").text
    assert "Live System Story" in html
    assert "story-map" in html
    assert "story-stages" in html

    with db_session_factory() as db:
        ua = User(email="story-a@example.com", hashed_password="x", tenant_id="tenant-sa")
        ub = User(email="story-b@example.com", hashed_password="x", tenant_id="tenant-sb")
        db.add_all([ua, ub])
        db.commit()
        db.refresh(ua)
        db.refresh(ub)
        ua_id, ub_id = ua.id, ub.id

    h_a = {"Authorization": f"Bearer {_make_token(secret, ua_id, 'story-a@example.com', 'tenant-sa')}"}
    h_b = {"Authorization": f"Bearer {_make_token(secret, ub_id, 'story-b@example.com', 'tenant-sb')}"}

    # Empty tenant baseline is honestly healthy_baseline with empty events
    base = client.get("/dashboard/api/story", headers=h_a)
    assert base.status_code == 200
    assert base.json()["stage"] == "healthy_baseline"
    assert base.json()["events"] == []

    # Seed verified resolved incident + linked history/decision/anomaly
    t0 = datetime.now(timezone.utc) - timedelta(seconds=30)
    with db_session_factory() as db:
        inc = IncidentRecord(
            tenant_id="tenant-sa",
            failure_type="worker_or_process_crash",
            severity="high",
            affected_service="background-job-worker",
            status="resolved",
            detected_at=t0,
            resolved_at=t0 + timedelta(seconds=25),
        )
        db.add(inc)
        db.commit()
        db.refresh(inc)
        hist = RecoveryHistory(
            incident_id=inc.id,
            recovery_action="restart_pod",
            attempt_number=1,
            target_resource="pod/worker-1",
            outcome="success",
            verification_status="passed",
            started_at=t0 + timedelta(seconds=8),
            completed_at=t0 + timedelta(seconds=22),
        )
        db.add(hist)
        db.commit()
        db.refresh(hist)
        db.add(
            RecoveryDecisionRecord(
                tenant_id="tenant-sa",
                incident_id=inc.id,
                recovery_history_id=hist.id,
                recommender_source="rule_based",
                evidence_json="{}",
                evidence_fingerprint="fp-story",
                diagnosed_root_cause="worker_or_process_crash",
                recommended_action="restart_pod",
                target_service="background-job-worker",
                confidence=0.9,
                reasoning="Degraded worker heartbeat with healthy sibling",
                recommendation_fingerprint="rec-story",
                safety_approved=True,
                approval_status="approved",
                execution_status="success",
                app_verification_status="passed",
                outcome_verified=True,
            )
        )
        db.add(
            AnomalyFinding(
                tenant_id="tenant-sa",
                incident_id=inc.id,
                affected_service="background-job-worker",
                detector_source="rule_baseline",
                anomaly_score=0.75,
                is_anomaly=True,
                anomaly_type="worker_heartbeat_degraded",
                metrics_json="{}",
                detection_latency_ms=1.2,
                detected_at=t0 + timedelta(seconds=3),
            )
        )
        db.commit()
        inc_id = inc.id

    # Cross-tenant denied
    assert client.get(f"/dashboard/api/story?incident_id={inc_id}", headers=h_b).status_code == 403

    # Tenant owner receives full lifecycle story and sorted events
    res = client.get(f"/dashboard/api/story?incident_id={inc_id}", headers=h_a)
    assert res.status_code == 200
    body = res.json()
    assert body["stage"] == "verified_resolved"
    assert body["decision"]["recommended_action"] == "restart_pod"
    assert body["ml_finding"]["anomaly_type"] == "worker_heartbeat_degraded"
    stages = [e["stage"] for e in body["events"]]
    assert "detection" in stages and "recovery_execution" in stages and "outcome" in stages


def test_story_topology_events_dict_shape_sanitization_and_fail_safe(dashboard_client, db_session_factory, monkeypatch):
    from backend.auth_service.models import User
    from backend.failure_simulator import simulator as sim_mod
    from backend.observability.incidents import IncidentRecord
    from backend.observability.story_events import emit_story_event, sanitize_event_detail

    client, secret = dashboard_client

    # 1. Auth required on topology, events, and stream
    assert client.get("/dashboard/api/topology").status_code == 401
    assert client.get("/dashboard/api/story/events").status_code == 401
    assert client.get("/dashboard/api/story/stream").status_code == 401

    # 2. UI uses Object.entries (never .map on active_simulations dict)
    html = client.get("/dashboard").text
    assert "Object.entries(d.active_simulations || {})" in html
    assert "d.active_simulations || []).map" not in html
    assert "REPLAY MODE" in html

    # 3. Secret sanitization
    cleaned = sanitize_event_detail("Authorization: Bearer abc.def.ghi api_key=supersecret")
    assert "abc.def.ghi" not in cleaned
    assert "supersecret" not in cleaned
    assert "[REDACTED]" in cleaned

    # 4. Event-writer failure is non-fatal (never raises)
    def _boom():
        raise RuntimeError("DB down")
    assert emit_story_event(_boom, tenant_id="t", node="n", event_type="detected", detail="x") is None

    with db_session_factory() as db:
        ua = User(email="ev-a@example.com", hashed_password="x", tenant_id="tenant-ea")
        ub = User(email="ev-b@example.com", hashed_password="x", tenant_id="tenant-eb")
        db.add_all([ua, ub])
        db.commit()
        db.refresh(ua)
        db.refresh(ub)
        inc_a = IncidentRecord(
            tenant_id="tenant-ea",
            failure_type="worker_or_process_crash",
            severity="high",
            affected_service="background-job-worker",
            status="open",
        )
        db.add(inc_a)
        db.commit()
        db.refresh(inc_a)
        ua_id, ub_id, inc_a_id = ua.id, ub.id, inc_a.id

    h_a = {"Authorization": f"Bearer {_make_token(secret, ua_id, 'ev-a@example.com', 'tenant-ea')}"}
    h_b = {"Authorization": f"Bearer {_make_token(secret, ub_id, 'ev-b@example.com', 'tenant-eb')}"}

    # 5. Topology contains all required nodes & directed protocol edges (with Kafka topics)
    topo = client.get("/dashboard/api/topology", headers=h_a)
    assert topo.status_code == 200
    t_body = topo.json()
    node_ids = {n["id"] for n in t_body["nodes"]}
    for required in {
        "api-gateway", "auth-service", "project-task-service",
        "background-job-service", "background-job-worker", "background-job-scheduler",
        "notification-service", "integration-service", "postgres", "redis", "kafka",
    }:
        assert required in node_ids
    protos = {e["protocol"] for e in t_body["edges"]}
    assert {"http", "sql", "redis", "kafka"} <= protos
    assert any(e.get("topic") == "background-jobs" for e in t_body["edges"])
    assert any(e.get("topic") == "notification-events" for e in t_body["edges"])

    # 6. active_simulations dict returned properly (not crashing story endpoint)
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("FAILURE_SIMULATION_ENABLED", "true")
    monkeypatch.setattr(sim_mod, "_get_redis_client", lambda: None)
    monkeypatch.setattr(sim_mod, "list_active_simulations", lambda: {"postgres": {"target_service": "postgres", "failure_type": "connection_failure"}})
    st = client.get(f"/dashboard/api/story?incident_id={inc_a_id}", headers=h_a)
    assert st.status_code == 200
    assert isinstance(st.json()["active_simulations"], dict)
    assert st.json()["dependencies"]["postgres"] == "failed"
    assert st.json()["stage"] != "verified_resolved"

    # 7. Append-only event ordering, after_seq resume, and tenant isolation
    s1 = emit_story_event(db_session_factory, tenant_id="tenant-ea", incident_id=inc_a_id, node="background-job-worker", event_type="injected", status="injected", source="operator", detail="sim started")
    s2 = emit_story_event(db_session_factory, tenant_id="tenant-ea", incident_id=inc_a_id, node="background-job-worker", event_type="detected", status="anomaly", source="rule_baseline", detail="heartbeat degraded")
    assert s1 is not None and s2 is not None and s2 > s1

    ev_all = client.get(f"/dashboard/api/story/events?incident_id={inc_a_id}", headers=h_a).json()
    assert [e["seq"] for e in ev_all["events"]] == [s1, s2]
    ev_resume = client.get(f"/dashboard/api/story/events?after_seq={s1}&incident_id={inc_a_id}", headers=h_a).json()
    assert [e["seq"] for e in ev_resume["events"]] == [s2]
    assert client.get(f"/dashboard/api/story/events?incident_id={inc_a_id}", headers=h_b).status_code == 403


def test_story_stage_rail_map_contrast_and_unified_node_status(dashboard_client, db_session_factory):
    """Regression tests for the 3 Live System Story bugs:
    1. Stage rail derived from stored event history, stale-response guard, blocked/failed/escalated/disconnected.
    2. Map nodes/edges clearly visible by default; dim only on hover/focus then restore.
    3. Single computeStoryNodeStatus() with failed > degraded > recovering > healthy > unknown and no green before verification."""
    from datetime import datetime, timezone
    from backend.auth_service.models import User
    from backend.observability.incidents import IncidentRecord, RecoveryDecisionRecord

    client, secret = dashboard_client
    html = client.get("/dashboard").text

    # 1. Stage rail + stale response guard + disconnected state
    assert "function deriveStoryStageRail(" in html
    assert "STORY_REQ_ID" in html
    assert "DISCONNECTED" in html
    assert "BLOCKED" in html
    assert "resetStoryState()" in html

    # 2. Clear default map contrast + hover-only CSS dim toggle (never stuck on click/focus) + Escape reset
    assert 'line.setAttribute("stroke", impacted ? "#ef4444" : (atRisk ? "#f59e0b" : "#2dd4bf"))' in html
    assert "function applyStoryHoverClasses(" in html
    assert 'g.addEventListener("focus"' not in html
    assert 'ev.key === "Escape"' in html
    assert "fault removed, not self-healed" in html
    assert "const impacted = calleeBad && callerBad;" in html

    # 3. Single unified node status function with precedence & no green before verification
    assert "function computeStoryNodeStatus(" in html
    assert "const rank = { unknown: 0, healthy: 1, at_risk: 2, recovering: 3, degraded: 4, failed: 5 };" in html

    # 4. Incident #90 regression: api-gateway must NOT inherit worker_heartbeat_degraded signal
    from backend.recovery_intelligence.anomaly import RuleAnomalyDetector
    gw_pred = RuleAnomalyDetector().predict(
        metrics={"http_error_rate": 0.0},
        k8s_state={"replicas": 1, "ready_replicas": 1},
        app_signals={"worker_heartbeats": {"status": "degraded", "healthy_workers": ["w1", "w2"], "stale_workers": ["w3"]}},
        service_name="api-gateway",
    )
    assert gw_pred.anomaly_type != "worker_heartbeat_degraded"
    assert gw_pred.is_anomaly is False

    wk_pred = RuleAnomalyDetector().predict(
        metrics={},
        k8s_state={"replicas": 2, "ready_replicas": 2},
        app_signals={"worker_heartbeats": {"status": "degraded", "healthy_workers": ["w1"], "stale_workers": ["w2"]}},
        service_name="background-job-worker",
    )
    assert wk_pred.is_anomaly is True
    assert wk_pred.anomaly_type == "worker_heartbeat_degraded"

    # Backend must NOT report verified_resolved without verified recovery
    with db_session_factory() as db:
        u = User(email="unver@example.com", hashed_password="x", tenant_id="tenant-uv")
        db.add(u)
        db.commit()
        db.refresh(u)
        inc_blocked = IncidentRecord(
            tenant_id="tenant-uv",
            failure_type="database_saturation",
            severity="high",
            affected_service="postgres",
            status="open",
            detected_at=datetime.now(timezone.utc),
        )
        db.add(inc_blocked)
        db.commit()
        db.refresh(inc_blocked)
        db.add(
            RecoveryDecisionRecord(
                tenant_id="tenant-uv",
                incident_id=inc_blocked.id,
                recommender_source="llm",
                evidence_json="{}",
                evidence_fingerprint="fp-blk",
                diagnosed_root_cause="database_saturation",
                recommended_action="unknown",
                target_service="postgres",
                confidence=0.2,
                reasoning="insufficient",
                recommendation_fingerprint="rec-blk",
                safety_approved=False,
                approval_status="pending",
            )
        )
        db.commit()
        uid, inc_id = u.id, inc_blocked.id

    h = {"Authorization": f"Bearer {_make_token(secret, uid, 'unver@example.com', 'tenant-uv')}"}
    st = client.get(f"/dashboard/api/story?incident_id={inc_id}", headers=h)
    assert st.status_code == 200
    assert st.json()["stage"] == "blocked"


def test_story_exposes_real_scheduler_heartbeat(dashboard_client, db_session_factory, monkeypatch):
    from backend.auth_service.models import User
    from backend.observability import health

    client, secret = dashboard_client
    with db_session_factory() as db:
        u = User(email="sched@example.com", hashed_password="x", tenant_id="tenant-sc")
        db.add(u)
        db.commit()
        db.refresh(u)
        uid = u.id
    h = {"Authorization": f"Bearer {_make_token(secret, uid, 'sched@example.com', 'tenant-sc')}"}

    monkeypatch.setattr(health, "check_worker_heartbeat", lambda name: "healthy" if name == "background-job-scheduler" else "unhealthy")
    r_ok = client.get("/dashboard/api/story", headers=h)
    assert r_ok.status_code == 200
    sched = r_ok.json()["services"]["background-job-scheduler"]
    assert sched["status"] == "healthy"
    assert sched["heartbeat"] == "healthy"

    monkeypatch.setattr(health, "check_worker_heartbeat", lambda name: "stale")
    r_bad = client.get("/dashboard/api/story", headers=h)
    assert r_bad.status_code == 200
    assert r_bad.json()["services"]["background-job-scheduler"]["status"] == "unhealthy"

    monkeypatch.setattr(health, "check_worker_heartbeat", lambda name: "not_configured")
    r_unk = client.get("/dashboard/api/story", headers=h)
    assert r_unk.status_code == 200
    assert r_unk.json()["services"]["background-job-scheduler"]["status"] == "unknown"


def test_story_reads_never_trigger_recovery_and_postgres_healthy_without_stale_bleed(dashboard_client, db_session_factory, monkeypatch):
    from datetime import datetime, timezone
    from sqlalchemy import select
    from backend.auth_service.models import User
    from backend.failure_simulator import simulator as sim_mod
    from backend.observability.incidents import IncidentRecord, RecoveryDecisionRecord, RecoveryHistory, SystemStoryEvent
    from backend.observability.story_events import emit_story_event, list_story_events
    from backend.recovery_intelligence import service as ri_service

    client, secret = dashboard_client
    with db_session_factory() as db:
        u = User(email="norec@example.com", hashed_password="x", tenant_id="tenant-nr")
        db.add(u)
        db.commit()
        db.refresh(u)
        uid = u.id
        old_pg = IncidentRecord(
            tenant_id="tenant-nr",
            failure_type="database_saturation",
            severity="high",
            affected_service="postgres",
            status="resolved",
            detected_at=datetime.now(timezone.utc),
            resolved_at=datetime.now(timezone.utc),
        )
        db.add(old_pg)
        db.commit()
        db.refresh(old_pg)
        old_pg_id = old_pg.id

    h = {"Authorization": f"Bearer {_make_token(secret, uid, 'norec@example.com', 'tenant-nr')}"}

    # Emit 3 events so after_seq=0 returns latest window ascending, after_seq>0 resumes strictly forward
    s1 = emit_story_event(db_session_factory, tenant_id="tenant-nr", incident_id=old_pg_id, node="postgres", event_type="detected", status="anomaly", detail="old pg")
    s2 = emit_story_event(db_session_factory, tenant_id="tenant-nr", incident_id=old_pg_id, node="postgres", event_type="escalated", status="escalated", detail="Escalation #1 created: test")
    s3 = emit_story_event(db_session_factory, tenant_id="tenant-nr", incident_id=old_pg_id, node="auth-service", event_type="evidence", status="collected", detail="latest")
    latest_two = list_story_events(db_session_factory, tenant_id="tenant-nr", after_seq=0, limit=2)
    assert [e["seq"] for e in latest_two] == [s2, s3]
    resumed = list_story_events(db_session_factory, tenant_id="tenant-nr", after_seq=s1, limit=10)
    assert [e["seq"] for e in resumed] == [s2, s3]

    # Ensure dashboard GET reads NEVER invoke run_autonomous_recovery / recommend_for_incident
    with monkeypatch.context() as mp:
        mp.setattr(ri_service, "run_autonomous_recovery", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("GET must not trigger recovery")))
        mp.setattr(ri_service, "recommend_for_incident", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("GET must not trigger diagnosis")))
        mp.setattr(sim_mod, "list_active_simulations", lambda: {})

        for path in ("/dashboard/api/story", "/dashboard/api/story/events", "/dashboard/api/topology", "/dashboard/api/overview"):
            assert client.get(path, headers=h).status_code == 200

        # With no active simulation, postgres dependency is honestly healthy
        story = client.get("/dashboard/api/story", headers=h).json()
        assert story["dependencies"]["postgres"] == "healthy"
        assert story["active_simulations"] == {}

    # UI scopes nodeEvents to selected incident id and marks ended resolved faults as healthy (not degraded)
    html = client.get("/dashboard").text
    assert "Number(e.incident_id) === Number(d.incident.id)" in html
    assert "isSelectedTarget && inc.status === \"resolved\"" in html

    # No recovery history created by reads
    with db_session_factory() as db:
        assert db.scalars(select(RecoveryHistory)).all() == []
        assert db.scalars(select(RecoveryDecisionRecord)).all() == []

    # Duplicate escalated event guard on run_autonomous_recovery
    from unittest.mock import patch
    from backend.observability.incidents import EscalationRecord
    with db_session_factory() as db:
        inc2 = IncidentRecord(
            tenant_id="tenant-nr",
            failure_type="database_saturation",
            severity="high",
            affected_service="postgres",
            status="open",
            detected_at=datetime.now(timezone.utc),
        )
        db.add(inc2)
        db.commit()
        db.refresh(inc2)
        inc2_id = inc2.id
        dec2 = RecoveryDecisionRecord(
            tenant_id="tenant-nr",
            incident_id=inc2_id,
            recommender_source="llm",
            evidence_json="{}",
            evidence_fingerprint="fp-d2",
            diagnosed_root_cause="database_saturation",
            recommended_action="unknown",
            target_service="postgres",
            confidence=0.0,
            reasoning="escalate",
            recommendation_fingerprint="rec-d2",
            safety_approved=False,
            safety_reasons_json='["unknown not executable"]',
            approval_status="pending",
        )
        db.add(dec2)
        db.commit()
        db.refresh(dec2)
        dec2_obj = dec2

    class _FakeCoord:
        policy_config = type("C", (), {"cooldown_seconds": 60, "max_retries": 2})()
        k8s_client = None

    with patch("backend.recovery_intelligence.service.recommend_for_incident", return_value=dec2_obj):
        ri_service.run_autonomous_recovery(incident_id=inc2_id, session_factory=db_session_factory, coordinator=_FakeCoord())
        ri_service.run_autonomous_recovery(incident_id=inc2_id, session_factory=db_session_factory, coordinator=_FakeCoord())

    with db_session_factory() as db:
        esc_events = db.scalars(
            select(SystemStoryEvent).where(
                SystemStoryEvent.incident_id == inc2_id,
                SystemStoryEvent.event_type == "escalated",
            )
        ).all()
        assert len(esc_events) == 1

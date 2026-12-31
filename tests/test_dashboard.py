"""Tests for Phase 6 Self-Heal Dashboard API and UI."""

import json
import logging
from datetime import datetime, timedelta, timezone

import jwt
import pytest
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

    # Execute d1 (mock execute_approved_decision so we don't need live k8s cluster here)
    monkeypatch.setattr(
        dashboard_router,
        "execute_approved_decision",
        lambda decision_id, session_factory, coordinator, authorization_token=None: {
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

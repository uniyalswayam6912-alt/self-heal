import json
import time
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.api_gateway.main import app as gateway_app
from backend.dashboard.router import DashboardUser, get_dashboard_user
from backend.auth_service.database import SessionLocal
from backend.auth_service.main import app as auth_app
from backend.background_job_service.models import Job
from backend.background_job_service.worker import process_job
from backend.failure_simulator.simulator import (
    clear_all_simulations,
    get_active_simulation,
    start_simulation,
    stop_simulation,
)
from backend.integration_service.api_client import send_api_request
from backend.observability.incidents import IncidentRecord


@pytest.fixture(autouse=True)
def reset_simulations(monkeypatch):
    monkeypatch.setenv("APP_ENV", "testing")
    monkeypatch.setenv("FAILURE_SIMULATION_ENABLED", "true")
    gateway_app.dependency_overrides[get_dashboard_user] = lambda: DashboardUser(
        user_id=1, email="operator@example.com", tenant_id="tenant-test"
    )
    yield
    gateway_app.dependency_overrides.pop(get_dashboard_user, None)
    clear_all_simulations()


def test_simulation_disabled_by_default_and_blocked_in_production(monkeypatch):
    monkeypatch.setenv("FAILURE_SIMULATION_ENABLED", "false")
    with pytest.raises(PermissionError):
        start_simulation("api-gateway", "http_500", duration_seconds=10)

    with TestClient(gateway_app) as client:
        res = client.post(
            "/simulations/start",
            json={"target_service": "api-gateway", "failure_type": "http_500", "duration_seconds": 10},
        )
        assert res.status_code == 403

    monkeypatch.setenv("FAILURE_SIMULATION_ENABLED", "true")
    monkeypatch.setenv("APP_ENV", "production")
    with pytest.raises(PermissionError):
        start_simulation("api-gateway", "http_500", duration_seconds=10)


def test_api_gateway_latency_and_http_errors_and_restoration():
    with TestClient(gateway_app) as client:
        # HTTP 500
        start = client.post(
            "/simulations/start",
            json={"target_service": "api-gateway", "failure_type": "http_500", "duration_seconds": 30},
        )
        assert start.status_code == 200
        assert client.get("/auth/health").status_code == 500

        # HTTP 503
        client.post(
            "/simulations/start",
            json={"target_service": "api-gateway", "failure_type": "http_503", "duration_seconds": 30},
        )
        assert client.get("/auth/health").status_code == 503

        # Latency
        client.post(
            "/simulations/start",
            json={
                "target_service": "api-gateway",
                "failure_type": "latency",
                "duration_seconds": 30,
                "params": {"latency_ms": 150},
            },
        )
        t0 = time.perf_counter()
        # Downstream connect error happens after artificial latency
        res = client.get("/auth/health")
        elapsed_ms = (time.perf_counter() - t0) * 1000
        assert elapsed_ms >= 130
        assert res.status_code in {200, 502}

        # Stop restores normal routing
        stop = client.post("/simulations/stop", json={"target_service": "api-gateway"})
        assert stop.status_code == 200
        assert get_active_simulation("api-gateway") is None


def test_gateway_simulation_routes_require_authentication():
    gateway_app.dependency_overrides.pop(get_dashboard_user, None)
    try:
        with TestClient(gateway_app) as client:
            payload = {"target_service": "api-gateway", "failure_type": "http_500", "duration_seconds": 10}
            assert client.post("/simulations/start", json=payload).status_code == 401
            assert client.post("/simulations/stop", json={"target_service": "api-gateway"}).status_code == 401
    finally:
        gateway_app.dependency_overrides[get_dashboard_user] = lambda: DashboardUser(
            user_id=1, email="operator@example.com", tenant_id="tenant-test"
        )


def test_background_job_worker_crash_simulation_and_restoration():
    db = SessionLocal()
    try:
        job = Job(
            owner_id=1,
            job_type="service_health_check",
            source_service="test",
            status="queued",
            max_retries=2,
        )
        db.add(job)
        db.commit()
        db.refresh(job)
        job_id = job.id
    finally:
        db.close()

    state = start_simulation(
        "background-job-worker",
        "crash",
        duration_seconds=30,
        session_factory=SessionLocal,
    )
    assert state["incident_id"] is not None

    with patch("backend.background_job_service.worker.publish_job_event"):
        outcome = process_job(job_id, session_factory=SessionLocal)
    assert outcome == "retry_scheduled"

    stop_simulation("background-job-worker", session_factory=SessionLocal)

    db = SessionLocal()
    try:
        inc = db.get(IncidentRecord, state["incident_id"])
        assert inc is not None
        assert inc.affected_service == "background-job-worker"
        assert inc.failure_type == "sim:crash"
        assert inc.status == "open"
        assert inc.resolved_at is None
        assert len(inc.recovery_histories) == 0
    finally:
        db.close()


def test_kafka_interrupt_consumption_simulation():
    start_simulation("kafka", "interrupt_consumption", duration_seconds=30)
    sim = get_active_simulation("kafka")
    assert sim is not None
    assert sim["failure_type"] == "interrupt_consumption"

    stop_simulation("kafka")
    assert get_active_simulation("kafka") is None


def test_postgres_connection_failure_simulation_and_restoration():
    start_simulation("postgres", "connection_failure", duration_seconds=30, session_factory=SessionLocal)

    with TestClient(auth_app) as client:
        ready = client.get("/health/ready")
        assert ready.status_code == 503
        assert ready.json()["dependencies"]["database"] == "unhealthy"

        reg = client.post("/register", json={"email": "sim@example.com", "password": "Password123!"})
        assert reg.status_code == 503

    stop_simulation("postgres", session_factory=SessionLocal)

    with TestClient(auth_app) as client:
        ready_after = client.get("/health/ready")
        assert ready_after.status_code == 200
        assert ready_after.json()["dependencies"]["database"] == "healthy"


def test_integration_service_timeout_429_500_simulations():
    start_simulation("integration-service", "timeout", duration_seconds=30)
    with pytest.raises(httpx.ReadTimeout):
        send_api_request("https://example.com", "GET", "/test")

    start_simulation("integration-service", "http_429", duration_seconds=30, params={"retry_after": 2})
    res_429 = send_api_request("https://example.com", "GET", "/test")
    assert res_429["status_code"] == 429
    assert res_429["headers"]["Retry-After"] == "2"

    start_simulation("integration-service", "http_500", duration_seconds=30)
    res_500 = send_api_request("https://example.com", "GET", "/test")
    assert res_500["status_code"] == 500

    stop_simulation("integration-service")
    assert get_active_simulation("integration-service") is None


def test_simulation_auto_expires_without_resolving_incident_in_memory():
    state = start_simulation("api-gateway", "http_500", duration_seconds=1, session_factory=SessionLocal)
    assert get_active_simulation("api-gateway", session_factory=SessionLocal) is not None
    time.sleep(1.1)
    assert get_active_simulation("api-gateway", session_factory=SessionLocal) is None

    db = SessionLocal()
    try:
        inc = db.get(IncidentRecord, state["incident_id"])
        assert inc is not None
        assert inc.status == "open"
        assert inc.resolved_at is None
        assert len(inc.recovery_histories) == 0
    finally:
        db.close()


def test_simulation_auto_expires_without_resolving_incident_in_redis(monkeypatch):
    store: dict[str, str] = {}

    class FakeRedis:
        def setex(self, key, ttl, value):
            store[key] = value

        def get(self, key):
            return store.get(key)

        def delete(self, key):
            store.pop(key, None)

        def close(self):
            pass

    monkeypatch.setenv("REDIS_URL", "redis://localhost:6379/0")
    with patch("backend.failure_simulator.simulator._get_redis_client", return_value=FakeRedis()):
        state = start_simulation("api-gateway", "http_500", duration_seconds=1, session_factory=SessionLocal)
        assert get_active_simulation("api-gateway", session_factory=SessionLocal) is not None
        time.sleep(1.1)
        assert get_active_simulation("api-gateway", session_factory=SessionLocal) is None
        assert store == {}

    db = SessionLocal()
    try:
        inc = db.get(IncidentRecord, state["incident_id"])
        assert inc is not None
        assert inc.status == "open"
        assert inc.resolved_at is None
        assert len(inc.recovery_histories) == 0
    finally:
        db.close()


def test_postgres_simulation_blocks_auth_health_and_secret_template_clean():
    from pathlib import Path
    import yaml
    from fastapi.testclient import TestClient
    from backend.auth_service import main as auth_main

    client = TestClient(auth_main.app)
    start_simulation("postgres", "connection_failure", duration_seconds=15)
    try:
        r503 = client.get("/health")
        assert r503.status_code == 503
        assert "Database connection unavailable" in r503.text
    finally:
        stop_simulation("postgres")

    # Secret template must not override APP_ENV or FAILURE_SIMULATION_ENABLED from ConfigMap
    secret_doc = yaml.safe_load(Path("k8s/secret.example.yaml").read_text(encoding="utf-8"))
    sdata = secret_doc.get("stringData") or {}
    assert "FAILURE_SIMULATION_ENABLED" not in sdata
    assert "APP_ENV" not in sdata

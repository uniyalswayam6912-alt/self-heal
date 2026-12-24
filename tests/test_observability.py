import json
import logging
from pathlib import Path
from unittest.mock import MagicMock, patch

import yaml
from fastapi.testclient import TestClient

from backend.api_gateway.main import app as gateway_app
from backend.auth_service.database import SessionLocal
from backend.auth_service.main import app as auth_app
from backend.background_job_service.main import app as jobs_app
from backend.integration_service.main import app as integrations_app
from backend.notification_service.main import app as notifications_app
from backend.observability.incidents import IncidentRecord, RecoveryHistory
from backend.observability.logging import JsonLogFormatter, redact_secrets, request_id_ctx
from backend.observability.metrics import (
    EXTERNAL_API_FAILURES_TOTAL,
    KAFKA_CONSUMER_LAG,
)
from backend.project_task_service.main import app as projects_app
from tests.conftest import auth_headers


def test_structured_json_logging_includes_fields_and_redacts_secrets():
    formatter = JsonLogFormatter("auth-service")
    token = request_id_ctx.set("req-abc-123")
    try:
        try:
            raise ValueError("Failed with Bearer supersecrettoken123 and password=mysecretpw")
        except ValueError:
            import sys
            record = logging.LogRecord(
                name="auth.test",
                level=logging.ERROR,
                pathname=__file__,
                lineno=10,
                msg="Login error api_key=sk_live_999",
                args=(),
                exc_info=sys.exc_info(),
            )
        formatted = formatter.format(record)
    finally:
        request_id_ctx.reset(token)

    data = json.loads(formatted)
    assert data["service"] == "auth-service"
    assert data["level"] == "ERROR"
    assert data["request_id"] == "req-abc-123"
    assert "timestamp" in data
    assert "sk_live_999" not in formatted
    assert "supersecrettoken123" not in formatted
    assert "mysecretpw" not in formatted
    assert data["error"]["type"] == "ValueError"
    assert "traceback" in data["error"]
    assert "[REDACTED]" in redact_secrets("Authorization: Bearer abc.def.ghi")


def test_request_id_middleware_propagates_header():
    with TestClient(auth_app) as client:
        res = client.get("/health/live", headers={"X-Request-ID": "trace-42"})
    assert res.status_code == 200
    assert res.headers.get("X-Request-ID") == "trace-42"


def test_all_six_services_expose_metrics_and_track_requests_and_resources():
    services = [
        ("api-gateway", gateway_app),
        ("auth-service", auth_app),
        ("project-task-service", projects_app),
        ("background-job-service", jobs_app),
        ("notification-service", notifications_app),
        ("integration-service", integrations_app),
    ]

    for service_name, svc_app in services:
        with TestClient(svc_app) as client:
            client.get("/health/live")
            res = client.get("/metrics")
            assert res.status_code == 200, f"{service_name} /metrics failed"
            body = res.text
            assert "http_requests_total" in body
            assert "http_request_duration_seconds" in body
            assert f'selfheal_process_cpu_percent{{service="{service_name}"}}' in body
            assert f'selfheal_process_memory_rss_bytes{{service="{service_name}"}}' in body


def test_metrics_track_errors_kafka_lag_and_external_api_failures():
    user_a = auth_headers(user_id=1, email="a@example.com")
    with TestClient(integrations_app) as client:
        iid = client.post(
            "/integrations",
            json={"name": "DownAPI", "platform": "custom", "base_url": "https://api.example.org"},
            headers=user_a,
        ).json()["id"]
        client.patch(f"/integrations/{iid}/connect", headers=user_a)

        import httpx
        with patch(
            "backend.integration_service.main.send_api_request_with_retry",
            side_effect=httpx.ConnectTimeout("timeout"),
        ):
            r = client.post(
                f"/integrations/{iid}/request?method=GET&endpoint=/ping",
                headers=user_a,
            )
            assert r.status_code == 504

        KAFKA_CONSUMER_LAG.labels(
            service="notification-service",
            topic="notification-events",
            partition="0",
            group_id="notification-service",
        ).set(7)

        metrics_text = client.get("/metrics").text
        assert "external_api_failures_total" in metrics_text
        assert 'kafka_consumer_lag{group_id="notification-service",partition="0",service="notification-service",topic="notification-events"} 7.0' in metrics_text
        assert EXTERNAL_API_FAILURES_TOTAL is not None


def test_liveness_and_readiness_checks_for_dependencies_and_workers(monkeypatch):
    with TestClient(auth_app) as client:
        assert client.get("/health/live").json() == {"service": "auth-service", "status": "alive"}
        ready = client.get("/health/ready")
        assert ready.status_code == 200
        assert ready.json()["dependencies"]["database"] == "healthy"

    # Redis failure makes readiness return 503
    monkeypatch.setenv("REDIS_URL", "redis://127.0.0.1:6399/0")
    mock_redis = MagicMock()
    mock_redis.ping.side_effect = ConnectionError("redis down")
    with patch("backend.observability.health.redis.from_url", return_value=mock_redis):
        with TestClient(auth_app) as client:
            not_ready = client.get("/health/ready")
            assert not_ready.status_code == 503
            assert not_ready.json()["status"] == "not_ready"
            assert not_ready.json()["dependencies"]["redis"] == "unhealthy"


def test_prometheus_and_grafana_configs_are_valid():
    prom_cfg = yaml.safe_load(Path("monitoring/prometheus/prometheus.yml").read_text())
    job_names = {c["job_name"] for c in prom_cfg["scrape_configs"]}
    assert {
        "api-gateway",
        "auth-service",
        "project-task-service",
        "background-job-service",
        "notification-service",
        "integration-service",
    }.issubset(job_names)

    rules_cfg = yaml.safe_load(Path("monitoring/prometheus/alert_rules.yml").read_text())
    alert_names = {r["alert"] for r in rules_cfg["groups"][0]["rules"]}
    assert {"ServiceDown", "HighHttpErrorRate", "HighResponseLatency", "HighKafkaConsumerLag"}.issubset(alert_names)

    dashboard = json.loads(Path("monitoring/grafana/dashboards/self_heal_overview.json").read_text())
    assert len(dashboard["panels"]) >= 6


def test_incident_records_and_recovery_history_models():
    db = SessionLocal()
    try:
        incident = IncidentRecord(
            failure_type="kafka_consumer_lag",
            severity="high",
            affected_service="notification-service",
            status="recovering",
            description="Consumer lag exceeded threshold",
        )
        db.add(incident)
        db.commit()
        db.refresh(incident)

        recovery = RecoveryHistory(
            incident_id=incident.id,
            recovery_action="restart_kafka_consumer",
            outcome="success",
            details="Consumer reconnected and lag cleared",
        )
        db.add(recovery)
        db.commit()
        db.refresh(incident)

        assert incident.id is not None
        assert len(incident.recovery_histories) == 1
        assert incident.recovery_histories[0].recovery_action == "restart_kafka_consumer"
        assert incident.recovery_histories[0].outcome == "success"
    finally:
        db.close()

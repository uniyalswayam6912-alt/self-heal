from unittest.mock import AsyncMock

import httpx
from fastapi.testclient import TestClient

from backend.api_gateway.main import app, resolve_target_path


def test_gateway_health_lists_only_existing_services():
    with TestClient(app) as client:
        res = client.get("/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "healthy"
    assert set(body["routes"]) == {"auth", "projects", "jobs", "notifications", "integrations"}
    assert "workflows" not in body["routes"]
    assert "reports" not in body["routes"]


def test_resolve_target_path_backward_compatible():
    assert resolve_target_path("auth", "login") == "login"
    assert resolve_target_path("auth", "health") == "health"
    assert resolve_target_path("projects", "") == "projects"
    assert resolve_target_path("projects", "1") == "projects/1"
    assert resolve_target_path("projects", "projects") == "projects"
    assert resolve_target_path("projects", "projects/5") == "projects/5"
    assert resolve_target_path("projects", "tasks/2") == "tasks/2"
    assert resolve_target_path("jobs", "") == "jobs"
    assert resolve_target_path("jobs", "metrics") == "jobs/metrics"
    assert resolve_target_path("jobs", "jobs/metrics") == "jobs/metrics"
    assert resolve_target_path("notifications", "") == "notifications"
    assert resolve_target_path("notifications", "user/1") == "notifications/user/1"
    assert resolve_target_path("integrations", "") == "integrations"
    assert resolve_target_path("integrations", "webhooks/github") == "webhooks/github"


def test_gateway_unknown_service_returns_404():
    with TestClient(app) as client:
        res = client.get("/workflows/test")
    assert res.status_code == 404
    assert res.json()["detail"] == "Unknown service"


def test_gateway_forwards_headers_query_body_and_status():
    captured = {}

    async def fake_request(method, url, params, content, headers):
        captured["method"] = method
        captured["url"] = url
        captured["params"] = dict(params)
        captured["content"] = content
        captured["headers"] = headers
        return httpx.Response(
            status_code=201,
            json={"created": True},
            headers={"X-Upstream": "ok"},
        )

    with TestClient(app) as client:
        app.state.http_client.request = AsyncMock(side_effect=fake_request)
        res = client.post(
            "/projects/tasks?project_id=7",
            json={"title": "Check logs"},
            headers={"Authorization": "Bearer abc123"},
        )

    assert res.status_code == 201
    assert res.json() == {"created": True}
    assert res.headers.get("x-upstream") == "ok"
    assert captured["method"] == "POST"
    assert captured["url"] == "http://project-task-service:8000/tasks"
    assert captured["params"] == {"project_id": "7"}
    assert captured["headers"].get("authorization") == "Bearer abc123"


def test_gateway_handles_downstream_connection_error_as_502():
    with TestClient(app) as client:
        app.state.http_client.request = AsyncMock(
            side_effect=httpx.ConnectError("refused")
        )
        res = client.get("/auth/me")
    assert res.status_code == 502
    assert res.json()["detail"] == "Downstream service unavailable"


def test_gateway_handles_downstream_timeout_as_504():
    with TestClient(app) as client:
        app.state.http_client.request = AsyncMock(
            side_effect=httpx.ReadTimeout("timed out")
        )
        res = client.get("/jobs")
    assert res.status_code == 504
    assert res.json()["detail"] == "Downstream service timed out"

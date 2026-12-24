from fastapi.testclient import TestClient

from backend.project_task_service.main import app
from tests.conftest import auth_headers, service_headers


def test_projects_and_tasks_require_authentication():
    with TestClient(app) as client:
        assert client.get("/projects").status_code == 401
        assert client.post("/projects", json={"name": "P"}).status_code == 401
        assert client.get("/tasks").status_code == 401


def test_project_and_task_crud_with_ownership_isolation():
    user_a = auth_headers(user_id=10, email="a@example.com")
    user_b = auth_headers(user_id=20, email="b@example.com")

    with TestClient(app) as client:
        # User A creates project
        p_res = client.post("/projects", json={"name": "Alpha", "description": "First"}, headers=user_a)
        assert p_res.status_code == 201
        project_id = p_res.json()["id"]
        assert p_res.json()["owner_id"] == 10

        # User B cannot see or mutate User A's project
        assert client.get("/projects", headers=user_b).json() == []
        assert client.get(f"/projects/{project_id}", headers=user_b).status_code == 403
        assert client.patch(f"/projects/{project_id}", json={"name": "Hijack"}, headers=user_b).status_code == 403
        assert client.delete(f"/projects/{project_id}", headers=user_b).status_code == 403

        # User A creates task; User B cannot create task inside A's project
        assert client.post(
            "/tasks",
            json={"title": "Sneaky", "project_id": project_id},
            headers=user_b,
        ).status_code == 403

        t_res = client.post(
            "/tasks",
            json={"title": "Fix gateway", "project_id": project_id},
            headers=user_a,
        )
        assert t_res.status_code == 201
        task_id = t_res.json()["id"]
        assert t_res.json()["status"] == "pending"

        # Update task status
        upd = client.patch(
            f"/tasks/{task_id}",
            json={"status": "in_progress", "title": "Fix API Gateway"},
            headers=user_a,
        )
        assert upd.status_code == 200
        assert upd.json()["status"] == "in_progress"
        assert upd.json()["title"] == "Fix API Gateway"

        # Explicit null status rejected cleanly with 422
        assert client.patch(f"/tasks/{task_id}", json={"status": None}, headers=user_a).status_code == 422

        # User B blocked from reading/updating/deleting task
        assert client.get(f"/tasks/{task_id}", headers=user_b).status_code == 403
        assert client.get(f"/tasks?project_id={project_id}", headers=user_b).status_code == 403
        assert client.patch(f"/tasks/{task_id}", json={"status": "completed"}, headers=user_b).status_code == 403
        assert client.delete(f"/tasks/{task_id}", headers=user_b).status_code == 403

        # Service token can access
        assert len(client.get("/projects", headers=service_headers()).json()) == 1

        # Missing records return 404
        assert client.get("/projects/99999", headers=user_a).status_code == 404
        assert client.get("/tasks/99999", headers=user_a).status_code == 404

        # Deleting project cascades to tasks
        assert client.delete(f"/projects/{project_id}", headers=user_a).status_code == 204
        assert client.get(f"/tasks/{task_id}", headers=user_a).status_code == 404


def test_blank_project_and_task_names_rejected():
    user_a = auth_headers(user_id=10, email="a@example.com")
    with TestClient(app) as client:
        assert client.post("/projects", json={"name": "   "}, headers=user_a).status_code == 422
        p_res = client.post("/projects", json={"name": "Valid"}, headers=user_a)
        pid = p_res.json()["id"]
        assert client.post("/tasks", json={"title": "   ", "project_id": pid}, headers=user_a).status_code == 422

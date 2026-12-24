from datetime import timedelta

import jwt
from fastapi.testclient import TestClient

from backend.auth_service.database import SessionLocal
from backend.auth_service.main import JWT_ALGORITHM, app
from backend.auth_service.models import User
from tests.conftest import TEST_JWT_SECRET, make_token


def test_auth_health_checks_database():
    with TestClient(app) as client:
        res = client.get("/health")
    assert res.status_code == 200
    assert res.json()["dependencies"]["database"] == "healthy"


def test_register_hashes_password_and_rejects_duplicate():
    with TestClient(app) as client:
        res = client.post(
            "/register",
            json={"email": "Alice@Example.com", "password": "StrongPassword123!"},
        )
        assert res.status_code == 201
        data = res.json()
        assert data["email"] == "alice@example.com"
        assert isinstance(data["id"], int)

        dup = client.post(
            "/register",
            json={"email": "alice@example.com", "password": "AnotherPassword123!"},
        )
        assert dup.status_code == 409

    db = SessionLocal()
    try:
        user = db.get(User, data["id"])
        assert user is not None
        assert user.hashed_password != "StrongPassword123!"
        assert user.hashed_password.startswith("$argon2")
    finally:
        db.close()


def test_login_issues_valid_jwt_with_user_id_and_me_works():
    with TestClient(app) as client:
        reg = client.post(
            "/register",
            json={"email": "bob@example.com", "password": "SecretPassword1!"},
        )
        user_id = reg.json()["id"]

        bad = client.post(
            "/login",
            json={"email": "bob@example.com", "password": "WrongPassword!"},
        )
        assert bad.status_code == 401

        login = client.post(
            "/login",
            json={"email": "BOB@example.com", "password": "SecretPassword1!"},
        )
        assert login.status_code == 200
        token = login.json()["access_token"]

        decoded = jwt.decode(token, TEST_JWT_SECRET, algorithms=[JWT_ALGORITHM])
        assert decoded["sub"] == "bob@example.com"
        assert decoded["user_id"] == user_id
        assert "exp" in decoded

        me = client.get("/me", headers={"Authorization": f"Bearer {token}"})
        assert me.status_code == 200
        assert me.json()["id"] == user_id
        assert me.json()["email"] == "bob@example.com"


def test_me_rejects_expired_invalid_and_deleted_user_tokens():
    with TestClient(app) as client:
        expired = make_token(user_id=999, email="ghost@example.com", expires_delta=timedelta(seconds=-5))
        res_exp = client.get("/me", headers={"Authorization": f"Bearer {expired}"})
        assert res_exp.status_code == 401

        res_bad = client.get("/me", headers={"Authorization": "Bearer not-a-jwt"})
        assert res_bad.status_code == 401

        valid_but_missing_user = make_token(user_id=999, email="ghost@example.com")
        res_missing = client.get("/me", headers={"Authorization": f"Bearer {valid_but_missing_user}"})
        assert res_missing.status_code == 401

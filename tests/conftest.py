import os
import tempfile
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from cryptography.fernet import Fernet

# Guard against double-import (pytest loads conftest.py as 'conftest', tests import 'tests.conftest').
if "SELF_HEAL_TEST_DB_URL" not in os.environ:
    _tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    _tmp.close()
    os.environ["SELF_HEAL_TEST_DB_PATH"] = _tmp.name
    os.environ["SELF_HEAL_TEST_DB_URL"] = f"sqlite:///{_tmp.name.replace(os.sep, '/')}"

TEST_DB_URL = os.environ["SELF_HEAL_TEST_DB_URL"]
TEST_JWT_SECRET = os.environ.setdefault("JWT_SECRET_KEY", "test-jwt-secret-key-for-self-heal-phase1-32bytes")
TEST_SERVICE_KEY = os.environ.setdefault("SERVICE_API_KEY", "test-internal-service-api-key-phase1")
os.environ.setdefault("INTEGRATION_ENCRYPTION_KEY", Fernet.generate_key().decode("utf-8"))
os.environ["DATABASE_URL"] = TEST_DB_URL
os.environ["AUTO_CREATE_TABLES"] = "false"
os.environ["ENABLE_NOTIFICATION_WORKERS"] = "false"
os.environ.setdefault("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")


def make_token(
    user_id: int = 1,
    email: str = "user@example.com",
    expires_delta: timedelta = timedelta(minutes=30),
    secret: str = TEST_JWT_SECRET,
) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": email,
        "user_id": user_id,
        "iat": now,
        "exp": now + expires_delta,
    }
    return jwt.encode(payload, secret, algorithm="HS256")


def auth_headers(
    user_id: int = 1,
    email: str = "user@example.com",
    expires_delta: timedelta = timedelta(minutes=30),
) -> dict[str, str]:
    token = make_token(user_id=user_id, email=email, expires_delta=expires_delta)
    return {"Authorization": f"Bearer {token}"}


def service_headers() -> dict[str, str]:
    return {"X-Service-Token": TEST_SERVICE_KEY}


@pytest.fixture(scope="session", autouse=True)
def init_schema():
    from backend.auth_service.database import Base as AuthBase, engine as auth_engine
    from backend.auth_service.models import User  # noqa: F401
    from backend.background_job_service.database import Base as JobBase
    from backend.background_job_service.models import Job  # noqa: F401
    from backend.integration_service.database import Base as IntegrationBase
    from backend.integration_service.models import Integration, IntegrationLog  # noqa: F401
    from backend.notification_service.database import Base as NotificationBase
    from backend.notification_service.models import Notification  # noqa: F401
    from backend.observability.incidents import IncidentRecord, ObservabilityBase, RecoveryHistory  # noqa: F401
    from backend.project_task_service.database import Base as ProjectBase
    from backend.project_task_service.models import Project, Task  # noqa: F401

    for base in (AuthBase, ProjectBase, JobBase, NotificationBase, IntegrationBase, ObservabilityBase):
        base.metadata.create_all(bind=auth_engine)

    yield

    for base in (ObservabilityBase, IntegrationBase, NotificationBase, JobBase, ProjectBase, AuthBase):
        base.metadata.drop_all(bind=auth_engine)
    auth_engine.dispose()
    db_path = os.environ.get("SELF_HEAL_TEST_DB_PATH")
    if db_path:
        try:
            os.unlink(db_path)
        except OSError:
            pass


@pytest.fixture(autouse=True)
def clean_tables():
    from sqlalchemy import text
    from backend.auth_service.database import engine

    with engine.begin() as conn:
        for table in (
            "autonomy_policy_configs",
            "anomaly_findings",
            "escalation_audit_logs",
            "escalation_records",
            "circuit_breaker_states",
            "recovery_target_locks",
            "recovery_authorizations",
            "recovery_decision_records",
            "recovery_history",
            "system_story_events",
            "incident_records",
            "integration_logs",
            "integrations",
            "notifications",
            "jobs",
            "tasks",
            "projects",
            "users",
        ):
            conn.execute(text(f"DELETE FROM {table}"))
    yield

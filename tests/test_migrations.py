import os
import tempfile

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect


def test_alembic_upgrade_downgrade_cycle(monkeypatch):
    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp.close()
    db_url = f"sqlite:///{tmp.name.replace(os.sep, '/')}"

    try:
        monkeypatch.setenv("DATABASE_URL", db_url)
        cfg = Config("alembic.ini")
        cfg.set_main_option("sqlalchemy.url", db_url)

        command.upgrade(cfg, "head")

        engine = create_engine(db_url)
        inspector = inspect(engine)
        tables = set(inspector.get_table_names())
        assert {
            "users",
            "projects",
            "tasks",
            "jobs",
            "notifications",
            "integrations",
            "integration_logs",
            "incident_records",
            "recovery_history",
            "recovery_decision_records",
            "recovery_authorizations",
            "recovery_target_locks",
            "circuit_breaker_states",
            "escalation_records",
            "escalation_audit_logs",
            "anomaly_findings",
            "autonomy_policy_configs",
            "system_story_events",
        }.issubset(tables)

        assert "owner_id" in {c["name"] for c in inspector.get_columns("projects")}
        assert "owner_id" in {c["name"] for c in inspector.get_columns("jobs")}
        assert "source_service" in {c["name"] for c in inspector.get_columns("jobs")}
        assert "retry_count" in {c["name"] for c in inspector.get_columns("jobs")}
        assert "event_id" in {c["name"] for c in inspector.get_columns("notifications")}
        assert "owner_id" in {c["name"] for c in inspector.get_columns("integrations")}
        assert "attempt_number" in {c["name"] for c in inspector.get_columns("recovery_history")}
        assert "target_resource" in {c["name"] for c in inspector.get_columns("recovery_history")}
        assert "verification_status" in {c["name"] for c in inspector.get_columns("recovery_history")}
        assert "idempotency_key" in {c["name"] for c in inspector.get_columns("system_story_events")}
        story_event_indexes = {index["name"] for index in inspector.get_indexes("system_story_events")}
        assert "ux_system_story_events_idempotency_key" in story_event_indexes
        engine.dispose()

        command.downgrade(cfg, "base")

        engine = create_engine(db_url)
        tables_after_down = set(inspect(engine).get_table_names())
        assert "users" not in tables_after_down
        assert "jobs" not in tables_after_down
        engine.dispose()

        command.upgrade(cfg, "head")
    finally:
        try:
            os.unlink(tmp.name)
        except OSError:
            pass

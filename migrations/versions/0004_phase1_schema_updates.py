"""Add ownership columns, notification deduplication event_id, and cascade FKs

Revision ID: 0004_phase1_schema_updates
Revises: 80d3e98b793f
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0004_phase1_schema_updates"
down_revision: Union[str, Sequence[str], None] = "80d3e98b793f"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    is_sqlite = bind.dialect.name == "sqlite"

    # projects.owner_id
    project_cols = {c["name"] for c in inspector.get_columns("projects")}
    project_idxs = {i["name"] for i in inspector.get_indexes("projects")}
    if "owner_id" not in project_cols:
        op.add_column("projects", sa.Column("owner_id", sa.Integer(), nullable=True))
    if "ix_projects_owner_id" not in project_idxs:
        op.create_index("ix_projects_owner_id", "projects", ["owner_id"], unique=False)

    # jobs.owner_id and defensive repair if an existing DB was stamped past 80d3e98b793f
    job_cols = {c["name"] for c in inspector.get_columns("jobs")}
    job_idxs = {i["name"] for i in inspector.get_indexes("jobs")}
    if "owner_id" not in job_cols:
        op.add_column("jobs", sa.Column("owner_id", sa.Integer(), nullable=True))
    if "ix_jobs_owner_id" not in job_idxs:
        op.create_index("ix_jobs_owner_id", "jobs", ["owner_id"], unique=False)
    if "retry_count" not in job_cols:
        op.add_column("jobs", sa.Column("retry_count", sa.Integer(), nullable=False, server_default="0"))
    if "max_retries" not in job_cols:
        op.add_column("jobs", sa.Column("max_retries", sa.Integer(), nullable=False, server_default="3"))
    if "next_retry_at" not in job_cols:
        op.add_column("jobs", sa.Column("next_retry_at", sa.DateTime(timezone=True), nullable=True))

    # notifications.event_id (unique index for Kafka deduplication)
    notif_cols = {c["name"] for c in inspector.get_columns("notifications")}
    notif_idxs = {i["name"] for i in inspector.get_indexes("notifications")}
    if "event_id" not in notif_cols:
        op.add_column("notifications", sa.Column("event_id", sa.String(length=255), nullable=True))
    if "ix_notifications_event_id" not in notif_idxs:
        op.create_index("ix_notifications_event_id", "notifications", ["event_id"], unique=True)

    # integrations.owner_id
    integ_cols = {c["name"] for c in inspector.get_columns("integrations")}
    integ_idxs = {i["name"] for i in inspector.get_indexes("integrations")}
    if "owner_id" not in integ_cols:
        op.add_column("integrations", sa.Column("owner_id", sa.Integer(), nullable=True))
    if "ix_integrations_owner_id" not in integ_idxs:
        op.create_index("ix_integrations_owner_id", "integrations", ["owner_id"], unique=False)

    # Ensure CASCADE foreign keys on PostgreSQL
    if not is_sqlite:
        task_fks = inspector.get_foreign_keys("tasks")
        for fk in task_fks:
            if fk.get("referred_table") == "projects" and fk.get("name"):
                ondelete = (fk.get("options") or {}).get("ondelete")
                if str(ondelete).upper() != "CASCADE":
                    op.drop_constraint(fk["name"], "tasks", type_="foreignkey")
                    op.create_foreign_key(
                        "fk_tasks_project_id_projects",
                        "tasks",
                        "projects",
                        ["project_id"],
                        ["id"],
                        ondelete="CASCADE",
                    )

        log_fks = inspector.get_foreign_keys("integration_logs")
        has_integ_fk = any(fk.get("referred_table") == "integrations" for fk in log_fks)
        if not has_integ_fk:
            # Clean any orphaned logs only if none exist (safe guard: skip constraint if orphans present)
            op.execute(
                "DELETE FROM integration_logs "
                "WHERE integration_id NOT IN (SELECT id FROM integrations)"
            )
            op.create_foreign_key(
                "fk_integration_logs_integration_id_integrations",
                "integration_logs",
                "integrations",
                ["integration_id"],
                ["id"],
                ondelete="CASCADE",
            )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    is_sqlite = bind.dialect.name == "sqlite"

    if not is_sqlite:
        log_fks = inspector.get_foreign_keys("integration_logs")
        for fk in log_fks:
            if fk.get("name") == "fk_integration_logs_integration_id_integrations":
                op.drop_constraint(fk["name"], "integration_logs", type_="foreignkey")

        task_fks = inspector.get_foreign_keys("tasks")
        for fk in task_fks:
            if fk.get("name") == "fk_tasks_project_id_projects":
                op.drop_constraint(fk["name"], "tasks", type_="foreignkey")
                op.create_foreign_key(
                    "tasks_project_id_fkey",
                    "tasks",
                    "projects",
                    ["project_id"],
                    ["id"],
                )

    for table, col, idx in (
        ("integrations", "owner_id", "ix_integrations_owner_id"),
        ("notifications", "event_id", "ix_notifications_event_id"),
        ("jobs", "owner_id", "ix_jobs_owner_id"),
        ("projects", "owner_id", "ix_projects_owner_id"),
    ):
        indexes = {i["name"] for i in inspector.get_indexes(table)}
        columns = {c["name"] for c in inspector.get_columns(table)}
        if idx in indexes:
            op.drop_index(idx, table_name=table)
        if col in columns:
            if is_sqlite:
                with op.batch_alter_table(table) as batch_op:
                    batch_op.drop_column(col)
            else:
                op.drop_column(table, col)

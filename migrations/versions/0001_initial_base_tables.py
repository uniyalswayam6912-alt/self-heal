"""Create initial base tables for all six services

Revision ID: 0001_initial_base_tables
Revises:
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0001_initial_base_tables"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    existing_tables = set(sa.inspect(bind).get_table_names())

    if "users" not in existing_tables:
        op.create_table(
            "users",
            sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
            sa.Column("email", sa.String(length=320), nullable=False),
            sa.Column("hashed_password", sa.String(length=255), nullable=False),
        )
        op.create_index("ix_users_id", "users", ["id"], unique=False)
        op.create_index("ix_users_email", "users", ["email"], unique=True)

    if "projects" not in existing_tables:
        op.create_table(
            "projects",
            sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
            sa.Column("name", sa.String(length=150), nullable=False),
            sa.Column("description", sa.Text(), nullable=True),
        )
        op.create_index("ix_projects_id", "projects", ["id"], unique=False)

    if "tasks" not in existing_tables:
        op.create_table(
            "tasks",
            sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
            sa.Column("title", sa.String(length=200), nullable=False),
            sa.Column("description", sa.Text(), nullable=True),
            sa.Column("status", sa.String(length=30), nullable=False, server_default="pending"),
            sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id"), nullable=False),
        )
        op.create_index("ix_tasks_id", "tasks", ["id"], unique=False)
        op.create_index("ix_tasks_project_id", "tasks", ["project_id"], unique=False)

    if "jobs" not in existing_tables:
        op.create_table(
            "jobs",
            sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
            sa.Column("job_type", sa.String(length=100), nullable=False),
            sa.Column("status", sa.String(length=30), nullable=False, server_default="queued"),
            sa.Column("input_data", sa.Text(), nullable=True),
            sa.Column("result", sa.Text(), nullable=True),
            sa.Column("error_message", sa.Text(), nullable=True),
            sa.Column(
                "created_at",
                sa.DateTime(timezone=True),
                server_default=sa.func.now(),
                nullable=False,
            ),
            sa.Column(
                "updated_at",
                sa.DateTime(timezone=True),
                server_default=sa.func.now(),
                nullable=False,
            ),
        )
        op.create_index("ix_jobs_id", "jobs", ["id"], unique=False)
        op.create_index("ix_jobs_status", "jobs", ["status"], unique=False)

    if "notifications" not in existing_tables:
        op.create_table(
            "notifications",
            sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
            sa.Column("user_id", sa.Integer(), nullable=False),
            sa.Column("recipient_email", sa.String(length=320), nullable=True),
            sa.Column("title", sa.String(length=200), nullable=False),
            sa.Column("message", sa.Text(), nullable=False),
            sa.Column("is_read", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column(
                "created_at",
                sa.DateTime(timezone=True),
                server_default=sa.func.now(),
                nullable=False,
            ),
            sa.Column("delivery_status", sa.String(length=20), nullable=False, server_default="pending"),
            sa.Column("retry_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("max_retries", sa.Integer(), nullable=False, server_default="3"),
            sa.Column("next_retry_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("error_message", sa.Text(), nullable=True),
        )
        op.create_index("ix_notifications_id", "notifications", ["id"], unique=False)
        op.create_index("ix_notifications_user_id", "notifications", ["user_id"], unique=False)

    if "integrations" not in existing_tables:
        op.create_table(
            "integrations",
            sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
            sa.Column("api_key", sa.Text(), nullable=True),
            sa.Column("access_token", sa.Text(), nullable=True),
            sa.Column("refresh_token", sa.Text(), nullable=True),
            sa.Column("name", sa.String(length=100), nullable=False),
            sa.Column("platform", sa.String(length=100), nullable=False),
            sa.Column("base_url", sa.String(length=500), nullable=False),
            sa.Column("webhook_secret", sa.Text(), nullable=True),
            sa.Column("status", sa.String(length=20), nullable=False, server_default="disconnected"),
            sa.Column(
                "created_at",
                sa.DateTime(timezone=True),
                server_default=sa.func.now(),
                nullable=False,
            ),
            sa.Column(
                "updated_at",
                sa.DateTime(timezone=True),
                server_default=sa.func.now(),
                nullable=False,
            ),
            sa.Column("oauth_token_url", sa.String(length=500), nullable=True),
            sa.Column("oauth_client_id", sa.Text(), nullable=True),
            sa.Column("oauth_client_secret", sa.Text(), nullable=True),
            sa.Column("last_error", sa.Text(), nullable=True),
            sa.Column("last_error_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_retry_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("last_response_time_ms", sa.Float(), nullable=True),
        )
        op.create_index("ix_integrations_id", "integrations", ["id"], unique=False)

    if "integration_logs" not in existing_tables:
        op.create_table(
            "integration_logs",
            sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
            sa.Column("integration_id", sa.Integer(), nullable=False),
            sa.Column("method", sa.String(length=10), nullable=False),
            sa.Column("endpoint", sa.String(length=500), nullable=False),
            sa.Column("status_code", sa.Integer(), nullable=True),
            sa.Column("response_time_ms", sa.Float(), nullable=True),
            sa.Column("success", sa.Boolean(), nullable=False),
            sa.Column("error_message", sa.Text(), nullable=True),
            sa.Column(
                "created_at",
                sa.DateTime(timezone=True),
                server_default=sa.func.now(),
                nullable=False,
            ),
        )
        op.create_index("ix_integration_logs_id", "integration_logs", ["id"], unique=False)
        op.create_index(
            "ix_integration_logs_integration_id",
            "integration_logs",
            ["integration_id"],
            unique=False,
        )


def downgrade() -> None:
    bind = op.get_bind()
    existing_tables = set(sa.inspect(bind).get_table_names())

    for table_name in (
        "integration_logs",
        "integrations",
        "notifications",
        "jobs",
        "tasks",
        "projects",
        "users",
    ):
        if table_name in existing_tables:
            op.drop_table(table_name)

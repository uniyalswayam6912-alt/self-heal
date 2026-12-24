"""Add incident_records and recovery_history tables

Revision ID: 0005_incident_recovery
Revises: 0004_phase1_schema_updates
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0005_incident_recovery"
down_revision: Union[str, Sequence[str], None] = "0004_phase1_schema_updates"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    existing_tables = set(sa.inspect(bind).get_table_names())

    if "incident_records" not in existing_tables:
        op.create_table(
            "incident_records",
            sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
            sa.Column("failure_type", sa.String(length=100), nullable=False),
            sa.Column("severity", sa.String(length=20), nullable=False),
            sa.Column("affected_service", sa.String(length=100), nullable=False),
            sa.Column("status", sa.String(length=30), nullable=False, server_default="open"),
            sa.Column("description", sa.Text(), nullable=True),
            sa.Column(
                "detected_at",
                sa.DateTime(timezone=True),
                server_default=sa.func.now(),
                nullable=False,
            ),
            sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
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
        op.create_index("ix_incident_records_id", "incident_records", ["id"], unique=False)
        op.create_index("ix_incident_records_failure_type", "incident_records", ["failure_type"], unique=False)
        op.create_index("ix_incident_records_severity", "incident_records", ["severity"], unique=False)
        op.create_index("ix_incident_records_affected_service", "incident_records", ["affected_service"], unique=False)
        op.create_index("ix_incident_records_status", "incident_records", ["status"], unique=False)

    if "recovery_history" not in existing_tables:
        op.create_table(
            "recovery_history",
            sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
            sa.Column(
                "incident_id",
                sa.Integer(),
                sa.ForeignKey("incident_records.id", ondelete="CASCADE"),
                nullable=False,
            ),
            sa.Column("recovery_action", sa.String(length=150), nullable=False),
            sa.Column("outcome", sa.String(length=30), nullable=False, server_default="pending"),
            sa.Column("details", sa.Text(), nullable=True),
            sa.Column(
                "started_at",
                sa.DateTime(timezone=True),
                server_default=sa.func.now(),
                nullable=False,
            ),
            sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        )
        op.create_index("ix_recovery_history_id", "recovery_history", ["id"], unique=False)
        op.create_index("ix_recovery_history_incident_id", "recovery_history", ["incident_id"], unique=False)
        op.create_index("ix_recovery_history_outcome", "recovery_history", ["outcome"], unique=False)


def downgrade() -> None:
    bind = op.get_bind()
    existing_tables = set(sa.inspect(bind).get_table_names())

    for table_name in ("recovery_history", "incident_records"):
        if table_name in existing_tables:
            op.drop_table(table_name)

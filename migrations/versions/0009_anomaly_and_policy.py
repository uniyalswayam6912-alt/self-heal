"""Add anomaly_findings and autonomy_policy_configs tables

Revision ID: 0009_anomaly_and_policy
Revises: 0008_autonomous_recovery
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import context, op

revision: str = "0009_anomaly_and_policy"
down_revision: Union[str, Sequence[str], None] = "0008_autonomous_recovery"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    is_offline = context.is_offline_mode()
    existing_tables: set[str] = set()
    if not is_offline:
        existing_tables = set(sa.inspect(op.get_bind()).get_table_names())

    if is_offline or "anomaly_findings" not in existing_tables:
        op.create_table(
            "anomaly_findings",
            sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
            sa.Column("tenant_id", sa.String(length=100), nullable=False, server_default="default"),
            sa.Column("affected_service", sa.String(length=100), nullable=False),
            sa.Column("detector_source", sa.String(length=30), nullable=False),
            sa.Column("anomaly_score", sa.Float(), nullable=False),
            sa.Column("is_anomaly", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("anomaly_type", sa.String(length=100), nullable=False),
            sa.Column("metrics_json", sa.Text(), nullable=False, server_default="{}"),
            sa.Column("detection_latency_ms", sa.Float(), nullable=False, server_default="0"),
            sa.Column(
                "incident_id",
                sa.Integer(),
                sa.ForeignKey("incident_records.id", ondelete="SET NULL"),
                nullable=True,
            ),
            sa.Column("detected_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        )
        for col in ("id", "tenant_id", "affected_service", "incident_id"):
            op.create_index(f"ix_anomaly_findings_{col}", "anomaly_findings", [col], unique=False)

    if is_offline or "autonomy_policy_configs" not in existing_tables:
        op.create_table(
            "autonomy_policy_configs",
            sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
            sa.Column("tenant_id", sa.String(length=100), nullable=False),
            sa.Column("autonomy_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("enabled_pairs_json", sa.Text(), nullable=False, server_default="[]"),
            sa.Column("cooldown_seconds", sa.Integer(), nullable=False, server_default="60"),
            sa.Column("max_retries", sa.Integer(), nullable=False, server_default="2"),
            sa.Column("max_replicas", sa.Integer(), nullable=False, server_default="5"),
            sa.Column("kill_switch", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("updated_by", sa.String(length=120), nullable=True),
            sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        )
        op.create_index("ix_autonomy_policy_configs_id", "autonomy_policy_configs", ["id"], unique=False)
        op.create_index("ix_autonomy_policy_configs_tenant_id", "autonomy_policy_configs", ["tenant_id"], unique=True)


def downgrade() -> None:
    is_offline = context.is_offline_mode()
    existing_tables: set[str] = set()
    if not is_offline:
        existing_tables = set(sa.inspect(op.get_bind()).get_table_names())

    for table in ("autonomy_policy_configs", "anomaly_findings"):
        if is_offline or table in existing_tables:
            op.drop_table(table)

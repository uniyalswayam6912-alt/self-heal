"""Add recovery_decision_records table for Phase 5 AI/ML recovery decisions

Revision ID: 0007_ai_decisions
Revises: 0006_recovery_fields
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import context, op

revision: str = "0007_ai_decisions"
down_revision: Union[str, Sequence[str], None] = "0006_recovery_fields"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    if not context.is_offline_mode():
        bind = op.get_bind()
        if "recovery_decision_records" in set(sa.inspect(bind).get_table_names()):
            return

    op.create_table(
        "recovery_decision_records",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
        sa.Column(
            "incident_id",
            sa.Integer(),
            sa.ForeignKey("incident_records.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "recovery_history_id",
            sa.Integer(),
            sa.ForeignKey("recovery_history.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("recommender_source", sa.String(length=30), nullable=False),
        sa.Column("model_name", sa.String(length=100), nullable=True),
        sa.Column("evidence_json", sa.Text(), nullable=False),
        sa.Column("evidence_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("diagnosed_root_cause", sa.String(length=200), nullable=False),
        sa.Column("recommended_action", sa.String(length=100), nullable=False),
        sa.Column("target_service", sa.String(length=100), nullable=False),
        sa.Column("requested_replicas", sa.Integer(), nullable=True),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("reasoning", sa.Text(), nullable=False),
        sa.Column("supporting_evidence_json", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("recommendation_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("safety_approved", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("safety_reasons_json", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("risks_json", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("approval_status", sa.String(length=30), nullable=False, server_default="pending"),
        sa.Column("approved_by", sa.String(length=120), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("approved_fingerprint", sa.String(length=64), nullable=True),
        sa.Column("execution_status", sa.String(length=30), nullable=False, server_default="not_executed"),
        sa.Column("app_verification_status", sa.String(length=30), nullable=True),
        sa.Column("app_verification_json", sa.Text(), nullable=True),
        sa.Column("outcome_verified", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    for col in (
        "id",
        "incident_id",
        "recovery_history_id",
        "evidence_fingerprint",
        "recommended_action",
        "recommendation_fingerprint",
        "approval_status",
        "execution_status",
        "app_verification_status",
        "outcome_verified",
    ):
        op.create_index(f"ix_recovery_decision_records_{col}", "recovery_decision_records", [col], unique=False)


def downgrade() -> None:
    if not context.is_offline_mode():
        bind = op.get_bind()
        if "recovery_decision_records" not in set(sa.inspect(bind).get_table_names()):
            return
    op.drop_table("recovery_decision_records")

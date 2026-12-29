"""Add autonomous recovery authorization, locks, circuit breaker, and escalation tables

Revision ID: 0008_autonomous_recovery
Revises: 0007_ai_decisions
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import context, op

revision: str = "0008_autonomous_recovery"
down_revision: Union[str, Sequence[str], None] = "0007_ai_decisions"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    is_offline = context.is_offline_mode()
    existing_tables: set[str] = set()
    inc_cols: set[str] = set()
    dec_cols: set[str] = set()

    if not is_offline:
        bind = op.get_bind()
        insp = sa.inspect(bind)
        existing_tables = set(insp.get_table_names())
        inc_cols = {c["name"] for c in insp.get_columns("incident_records")}
        dec_cols = {c["name"] for c in insp.get_columns("recovery_decision_records")}

    if is_offline or "tenant_id" not in inc_cols:
        op.add_column("incident_records", sa.Column("tenant_id", sa.String(length=100), nullable=True))
        op.create_index("ix_incident_records_tenant_id", "incident_records", ["tenant_id"], unique=False)

    if is_offline or "tenant_id" not in dec_cols:
        op.add_column("recovery_decision_records", sa.Column("tenant_id", sa.String(length=100), nullable=True))
        op.create_index("ix_recovery_decision_records_tenant_id", "recovery_decision_records", ["tenant_id"], unique=False)

    if is_offline or "recovery_authorizations" not in existing_tables:
        op.create_table(
            "recovery_authorizations",
            sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
            sa.Column("token_hash", sa.String(length=64), nullable=False),
            sa.Column("decision_id", sa.Integer(), sa.ForeignKey("recovery_decision_records.id", ondelete="CASCADE"), nullable=False),
            sa.Column("incident_id", sa.Integer(), sa.ForeignKey("incident_records.id", ondelete="CASCADE"), nullable=False),
            sa.Column("action", sa.String(length=100), nullable=False),
            sa.Column("target_service", sa.String(length=100), nullable=False),
            sa.Column("requested_replicas", sa.Integer(), nullable=True),
            sa.Column("evidence_fingerprint", sa.String(length=64), nullable=False),
            sa.Column("risk_policy_version", sa.String(length=40), nullable=False),
            sa.Column("risk_level", sa.String(length=30), nullable=False),
            sa.Column("authorized_by", sa.String(length=120), nullable=False),
            sa.Column("status", sa.String(length=30), nullable=False, server_default="issued"),
            sa.Column("issued_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        )
        op.create_index("ix_recovery_authorizations_id", "recovery_authorizations", ["id"], unique=False)
        op.create_index("ix_recovery_authorizations_token_hash", "recovery_authorizations", ["token_hash"], unique=True)
        op.create_index("ix_recovery_authorizations_decision_id", "recovery_authorizations", ["decision_id"], unique=False)
        op.create_index("ix_recovery_authorizations_incident_id", "recovery_authorizations", ["incident_id"], unique=False)
        op.create_index("ix_recovery_authorizations_target_service", "recovery_authorizations", ["target_service"], unique=False)
        op.create_index("ix_recovery_authorizations_status", "recovery_authorizations", ["status"], unique=False)
        op.create_index("ix_recovery_authorizations_expires_at", "recovery_authorizations", ["expires_at"], unique=False)

    if is_offline or "recovery_target_locks" not in existing_tables:
        op.create_table(
            "recovery_target_locks",
            sa.Column("target_service", sa.String(length=100), primary_key=True, nullable=False),
            sa.Column("incident_id", sa.Integer(), nullable=False),
            sa.Column("authorization_id", sa.Integer(), nullable=True),
            sa.Column("locked_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        )

    if is_offline or "circuit_breaker_states" not in existing_tables:
        op.create_table(
            "circuit_breaker_states",
            sa.Column("target_service", sa.String(length=100), primary_key=True, nullable=False),
            sa.Column("consecutive_failures", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("is_open", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("opened_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("cooldown_until", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_reason", sa.Text(), nullable=True),
            sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        )

    if is_offline or "escalation_records" not in existing_tables:
        op.create_table(
            "escalation_records",
            sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
            sa.Column("tenant_id", sa.String(length=100), nullable=False, server_default="default"),
            sa.Column("incident_id", sa.Integer(), sa.ForeignKey("incident_records.id", ondelete="CASCADE"), nullable=False),
            sa.Column("decision_id", sa.Integer(), sa.ForeignKey("recovery_decision_records.id", ondelete="SET NULL"), nullable=True),
            sa.Column("severity", sa.String(length=20), nullable=False),
            sa.Column("team", sa.String(length=50), nullable=False),
            sa.Column("target_service", sa.String(length=100), nullable=False),
            sa.Column("status", sa.String(length=30), nullable=False, server_default="open"),
            sa.Column("assigned_to", sa.String(length=120), nullable=True),
            sa.Column("acknowledged_by", sa.String(length=120), nullable=True),
            sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("resolved_by", sa.String(length=120), nullable=True),
            sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("human_verification_status", sa.String(length=30), nullable=True),
            sa.Column("summary_json", sa.Text(), nullable=False, server_default="{}"),
            sa.Column("notification_status", sa.String(length=30), nullable=False, server_default="pending"),
            sa.Column("notification_reference", sa.String(length=150), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        )
        for col in ("id", "tenant_id", "incident_id", "severity", "team", "target_service", "status"):
            op.create_index(f"ix_escalation_records_{col}", "escalation_records", [col], unique=False)

    if is_offline or "escalation_audit_logs" not in existing_tables:
        op.create_table(
            "escalation_audit_logs",
            sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
            sa.Column("escalation_id", sa.Integer(), sa.ForeignKey("escalation_records.id", ondelete="CASCADE"), nullable=False),
            sa.Column("tenant_id", sa.String(length=100), nullable=False),
            sa.Column("event_type", sa.String(length=50), nullable=False),
            sa.Column("actor", sa.String(length=120), nullable=False),
            sa.Column("details", sa.Text(), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        )
        for col in ("id", "escalation_id", "tenant_id"):
            op.create_index(f"ix_escalation_audit_logs_{col}", "escalation_audit_logs", [col], unique=False)


def downgrade() -> None:
    is_offline = context.is_offline_mode()
    existing_tables: set[str] = set()
    if not is_offline:
        bind = op.get_bind()
        existing_tables = set(sa.inspect(bind).get_table_names())

    for table in (
        "escalation_audit_logs",
        "escalation_records",
        "circuit_breaker_states",
        "recovery_target_locks",
        "recovery_authorizations",
    ):
        if is_offline or table in existing_tables:
            op.drop_table(table)

    if is_offline:
        op.drop_index("ix_recovery_decision_records_tenant_id", table_name="recovery_decision_records")
        op.drop_column("recovery_decision_records", "tenant_id")
        op.drop_index("ix_incident_records_tenant_id", table_name="incident_records")
        op.drop_column("incident_records", "tenant_id")
    else:
        bind = op.get_bind()
        insp = sa.inspect(bind)
        for table in ("recovery_decision_records", "incident_records"):
            cols = {c["name"] for c in insp.get_columns(table)}
            idxs = {i["name"] for i in insp.get_indexes(table)}
            idx_name = f"ix_{table}_tenant_id"
            if idx_name in idxs:
                op.drop_index(idx_name, table_name=table)
            if "tenant_id" in cols:
                if bind.dialect.name == "sqlite":
                    with op.batch_alter_table(table) as batch_op:
                        batch_op.drop_column("tenant_id")
                else:
                    op.drop_column(table, "tenant_id")

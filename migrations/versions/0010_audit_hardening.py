"""Add incident processing claims, tenant-bound authorizations, and escalation retry columns."""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import context, op

revision: str = "0010_audit_hardening"
down_revision: Union[str, Sequence[str], None] = "0009_anomaly_and_policy"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_column(table_name: str, column_name: str) -> bool:
    if context.is_offline_mode():
        return False
    insp = sa.inspect(op.get_bind())
    return column_name in {c["name"] for c in insp.get_columns(table_name)}


def upgrade() -> None:
    if not _has_column("incident_records", "processing_claim_owner"):
        op.add_column("incident_records", sa.Column("processing_claim_owner", sa.String(length=120), nullable=True))
    if not _has_column("incident_records", "processing_claimed_at"):
        op.add_column("incident_records", sa.Column("processing_claimed_at", sa.DateTime(timezone=True), nullable=True))

    if not _has_column("recovery_authorizations", "tenant_id"):
        op.add_column(
            "recovery_authorizations",
            sa.Column("tenant_id", sa.String(length=100), nullable=False, server_default="default"),
        )
        op.create_index("ix_recovery_authorizations_tenant_id", "recovery_authorizations", ["tenant_id"])

    if not _has_column("escalation_records", "notification_claimed_at"):
        op.add_column("escalation_records", sa.Column("notification_claimed_at", sa.DateTime(timezone=True), nullable=True))
    if not _has_column("escalation_records", "notification_retry_count"):
        op.add_column(
            "escalation_records",
            sa.Column("notification_retry_count", sa.Integer(), nullable=False, server_default="0"),
        )


def downgrade() -> None:
    op.drop_column("escalation_records", "notification_retry_count")
    op.drop_column("escalation_records", "notification_claimed_at")
    op.drop_index("ix_recovery_authorizations_tenant_id", table_name="recovery_authorizations")
    op.drop_column("recovery_authorizations", "tenant_id")
    op.drop_column("incident_records", "processing_claimed_at")
    op.drop_column("incident_records", "processing_claim_owner")

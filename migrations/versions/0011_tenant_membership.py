"""Add users.tenant_id and safe tenant backfill without guessing ownership."""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import context, op

revision: str = "0011_tenant_membership"
down_revision: Union[str, Sequence[str], None] = "0010_audit_hardening"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_column(table_name: str, column_name: str) -> bool:
    if context.is_offline_mode():
        return False
    insp = sa.inspect(op.get_bind())
    return column_name in {c["name"] for c in insp.get_columns(table_name)}


def upgrade() -> None:
    if not _has_column("users", "tenant_id"):
        op.add_column("users", sa.Column("tenant_id", sa.String(length=100), nullable=True))
        op.create_index("ix_users_tenant_id", "users", ["tenant_id"])

    # Safe deterministic backfill: copy explicit incident_records.tenant_id to
    # recovery_decision_records where missing; never guess ownership for NULL incidents.
    if not context.is_offline_mode():
        op.execute(
            sa.text(
                "UPDATE recovery_decision_records "
                "SET tenant_id = ("
                "  SELECT i.tenant_id FROM incident_records i "
                "  WHERE i.id = recovery_decision_records.incident_id"
                ") "
                "WHERE recovery_decision_records.tenant_id IS NULL "
                "AND EXISTS ("
                "  SELECT 1 FROM incident_records i "
                "  WHERE i.id = recovery_decision_records.incident_id AND i.tenant_id IS NOT NULL"
                ")"
            )
        )


def downgrade() -> None:
    op.drop_index("ix_users_tenant_id", table_name="users")
    op.drop_column("users", "tenant_id")

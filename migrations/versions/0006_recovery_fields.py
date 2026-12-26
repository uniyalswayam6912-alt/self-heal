"""Add attempt_number, target_resource, verification_status to recovery_history

Revision ID: 0006_recovery_fields
Revises: 0005_incident_recovery
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0006_recovery_fields"
down_revision: Union[str, Sequence[str], None] = "0005_incident_recovery"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    cols = {c["name"] for c in sa.inspect(bind).get_columns("recovery_history")}

    if "attempt_number" not in cols:
        op.add_column(
            "recovery_history",
            sa.Column("attempt_number", sa.Integer(), nullable=False, server_default="1"),
        )
    if "target_resource" not in cols:
        op.add_column(
            "recovery_history",
            sa.Column("target_resource", sa.String(length=150), nullable=True),
        )
    if "verification_status" not in cols:
        op.add_column(
            "recovery_history",
            sa.Column("verification_status", sa.String(length=30), nullable=True),
        )


def downgrade() -> None:
    bind = op.get_bind()
    cols = {c["name"] for c in sa.inspect(bind).get_columns("recovery_history")}

    if bind.dialect.name == "sqlite":
        with op.batch_alter_table("recovery_history") as batch_op:
            for col in ("verification_status", "target_resource", "attempt_number"):
                if col in cols:
                    batch_op.drop_column(col)
    else:
        for col in ("verification_status", "target_resource", "attempt_number"):
            if col in cols:
                op.drop_column("recovery_history", col)

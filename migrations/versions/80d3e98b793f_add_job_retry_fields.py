"""Add job retry fields

Revision ID: 80d3e98b793f
Revises: d6059e728bee
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "80d3e98b793f"
down_revision: Union[str, Sequence[str], None] = "d6059e728bee"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    columns = {col["name"] for col in sa.inspect(bind).get_columns("jobs")}

    if "retry_count" not in columns:
        op.add_column(
            "jobs",
            sa.Column(
                "retry_count",
                sa.Integer(),
                nullable=False,
                server_default="0",
            ),
        )

    if "max_retries" not in columns:
        op.add_column(
            "jobs",
            sa.Column(
                "max_retries",
                sa.Integer(),
                nullable=False,
                server_default="3",
            ),
        )

    if "next_retry_at" not in columns:
        op.add_column(
            "jobs",
            sa.Column(
                "next_retry_at",
                sa.DateTime(timezone=True),
                nullable=True,
            ),
        )


def downgrade() -> None:
    bind = op.get_bind()
    columns = {col["name"] for col in sa.inspect(bind).get_columns("jobs")}

    if bind.dialect.name == "sqlite":
        with op.batch_alter_table("jobs") as batch_op:
            for col in ("next_retry_at", "max_retries", "retry_count"):
                if col in columns:
                    batch_op.drop_column(col)
    else:
        for col in ("next_retry_at", "max_retries", "retry_count"):
            if col in columns:
                op.drop_column("jobs", col)

"""add source service to jobs"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "d6059e728bee"
down_revision: Union[str, Sequence[str], None] = "0001_initial_base_tables"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    columns = {col["name"] for col in inspector.get_columns("jobs")}
    indexes = {idx["name"] for idx in inspector.get_indexes("jobs")}

    if "source_service" not in columns:
        op.add_column(
            "jobs",
            sa.Column("source_service", sa.String(100), nullable=True),
        )
        op.execute(
            "UPDATE jobs SET source_service = 'legacy' "
            "WHERE source_service IS NULL"
        )
        if bind.dialect.name == "sqlite":
            with op.batch_alter_table("jobs") as batch_op:
                batch_op.alter_column("source_service", nullable=False)
        else:
            op.alter_column(
                "jobs",
                "source_service",
                nullable=False,
            )

    if "ix_jobs_source_service" not in indexes:
        op.create_index(
            "ix_jobs_source_service",
            "jobs",
            ["source_service"],
            unique=False,
        )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    columns = {col["name"] for col in inspector.get_columns("jobs")}
    indexes = {idx["name"] for idx in inspector.get_indexes("jobs")}

    if "ix_jobs_source_service" in indexes:
        op.drop_index("ix_jobs_source_service", table_name="jobs")
    if "source_service" in columns:
        if bind.dialect.name == "sqlite":
            with op.batch_alter_table("jobs") as batch_op:
                batch_op.drop_column("source_service")
        else:
            op.drop_column("jobs", "source_service")

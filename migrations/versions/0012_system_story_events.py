"""Add append-only tenant-scoped system_story_events table."""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import context, op

revision: str = "0012_system_story_events"
down_revision: Union[str, Sequence[str], None] = "0011_tenant_membership"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_table(table_name: str) -> bool:
    if context.is_offline_mode():
        return False
    insp = sa.inspect(op.get_bind())
    return table_name in insp.get_table_names()


def upgrade() -> None:
    if not _has_table("system_story_events"):
        op.create_table(
            "system_story_events",
            sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
            sa.Column("tenant_id", sa.String(length=100), nullable=False, server_default="default"),
            sa.Column(
                "incident_id",
                sa.Integer(),
                sa.ForeignKey("incident_records.id", ondelete="SET NULL"),
                nullable=True,
            ),
            sa.Column("node", sa.String(length=100), nullable=False),
            sa.Column("event_type", sa.String(length=50), nullable=False),
            sa.Column("status", sa.String(length=30), nullable=False, server_default="info"),
            sa.Column("source", sa.String(length=40), nullable=True),
            sa.Column("detail", sa.Text(), nullable=False, server_default=""),
            sa.Column(
                "created_at",
                sa.DateTime(timezone=True),
                server_default=sa.func.now(),
                nullable=False,
            ),
        )
        op.create_index("ix_system_story_events_id", "system_story_events", ["id"])
        op.create_index("ix_system_story_events_tenant_id", "system_story_events", ["tenant_id"])
        op.create_index("ix_system_story_events_incident_id", "system_story_events", ["incident_id"])
        op.create_index("ix_system_story_events_event_type", "system_story_events", ["event_type"])


def downgrade() -> None:
    if _has_table("system_story_events"):
        op.drop_index("ix_system_story_events_event_type", table_name="system_story_events")
        op.drop_index("ix_system_story_events_incident_id", table_name="system_story_events")
        op.drop_index("ix_system_story_events_tenant_id", table_name="system_story_events")
        op.drop_index("ix_system_story_events_id", table_name="system_story_events")
        op.drop_table("system_story_events")

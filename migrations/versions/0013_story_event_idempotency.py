"""Add an idempotency key for repeatable system story events."""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import context, op

revision: str = "0013_story_event_idempotency"
down_revision: Union[str, Sequence[str], None] = "0012_system_story_events"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    if context.is_offline_mode():
        op.add_column(
            "system_story_events",
            sa.Column("idempotency_key", sa.String(length=250), nullable=True),
        )
        op.create_index(
            "ux_system_story_events_idempotency_key",
            "system_story_events",
            ["idempotency_key"],
            unique=True,
        )
        return

    inspector = sa.inspect(op.get_bind())
    if "system_story_events" not in inspector.get_table_names():
        return
    columns = {column["name"] for column in inspector.get_columns("system_story_events")}
    if "idempotency_key" not in columns:
        op.add_column(
            "system_story_events",
            sa.Column("idempotency_key", sa.String(length=250), nullable=True),
        )
    indexes = {index["name"] for index in inspector.get_indexes("system_story_events")}
    if "ux_system_story_events_idempotency_key" not in indexes:
        op.create_index(
            "ux_system_story_events_idempotency_key",
            "system_story_events",
            ["idempotency_key"],
            unique=True,
        )


def downgrade() -> None:
    if context.is_offline_mode():
        op.drop_index("ux_system_story_events_idempotency_key", table_name="system_story_events")
        op.drop_column("system_story_events", "idempotency_key")
        return

    inspector = sa.inspect(op.get_bind())
    if "system_story_events" not in inspector.get_table_names():
        return
    indexes = {index["name"] for index in inspector.get_indexes("system_story_events")}
    if "ux_system_story_events_idempotency_key" in indexes:
        op.drop_index("ux_system_story_events_idempotency_key", table_name="system_story_events")
    columns = {column["name"] for column in inspector.get_columns("system_story_events")}
    if "idempotency_key" in columns:
        op.drop_column("system_story_events", "idempotency_key")

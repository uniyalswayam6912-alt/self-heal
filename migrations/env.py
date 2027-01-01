import os
from logging.config import fileConfig

from alembic import context
from dotenv import load_dotenv
from sqlalchemy import engine_from_config, pool

load_dotenv()

from backend.auth_service.database import Base as AuthBase
from backend.auth_service.models import User  # noqa: F401
from backend.background_job_service.database import Base as JobBase
from backend.background_job_service.models import Job  # noqa: F401
from backend.integration_service.database import Base as IntegrationBase
from backend.integration_service.models import Integration, IntegrationLog  # noqa: F401
from backend.notification_service.database import Base as NotificationBase
from backend.notification_service.models import Notification  # noqa: F401
from backend.observability.incidents import (  # noqa: F401
    AnomalyFinding,
    AutonomyPolicyRecord,
    CircuitBreakerState,
    EscalationAuditLog,
    EscalationRecord,
    IncidentRecord,
    ObservabilityBase,
    RecoveryAuthorization,
    RecoveryDecisionRecord,
    RecoveryHistory,
    RecoveryTargetLock,
    SystemStoryEvent,
)
from backend.project_task_service.database import Base as ProjectBase
from backend.project_task_service.models import Project, Task  # noqa: F401

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = [
    AuthBase.metadata,
    ProjectBase.metadata,
    JobBase.metadata,
    NotificationBase.metadata,
    IntegrationBase.metadata,
    ObservabilityBase.metadata,
]


def run_migrations_offline() -> None:
    url = config.get_main_option("sqlalchemy.url") or os.getenv("DATABASE_URL")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    database_url = os.getenv("DATABASE_URL")

    if not database_url:
        raise RuntimeError("DATABASE_URL is not set")

    config.set_main_option("sqlalchemy.url", database_url)

    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()

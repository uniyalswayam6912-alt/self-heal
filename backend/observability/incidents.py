from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class ObservabilityBase(DeclarativeBase):
    pass


class IncidentRecord(ObservabilityBase):
    __tablename__ = "incident_records"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    failure_type: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    affected_service: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(30), default="open", nullable=False, index=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
    resolved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    recovery_histories: Mapped[list["RecoveryHistory"]] = relationship(
        back_populates="incident",
        cascade="all, delete-orphan",
    )


class RecoveryHistory(ObservabilityBase):
    __tablename__ = "recovery_history"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incident_records.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    recovery_action: Mapped[str] = mapped_column(String(150), nullable=False)
    attempt_number: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    target_resource: Mapped[str | None] = mapped_column(String(150), nullable=True)
    outcome: Mapped[str] = mapped_column(String(30), default="pending", nullable=False, index=True)
    verification_status: Mapped[str | None] = mapped_column(String(30), nullable=True)
    details: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    incident: Mapped["IncidentRecord"] = relationship(back_populates="recovery_histories")

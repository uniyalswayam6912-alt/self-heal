from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text, func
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


class RecoveryDecisionRecord(ObservabilityBase):
    """Stores AI/ML and baseline recovery recommendations, safety checks, human approvals, and verified outcomes."""

    __tablename__ = "recovery_decision_records"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incident_records.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    recovery_history_id: Mapped[int | None] = mapped_column(
        ForeignKey("recovery_history.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    recommender_source: Mapped[str] = mapped_column(String(30), nullable=False)  # llm | rule_fallback | rule_baseline
    model_name: Mapped[str | None] = mapped_column(String(100), nullable=True)
    evidence_json: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    diagnosed_root_cause: Mapped[str] = mapped_column(String(200), nullable=False)
    recommended_action: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    target_service: Mapped[str] = mapped_column(String(100), nullable=False)
    requested_replicas: Mapped[int | None] = mapped_column(Integer, nullable=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    reasoning: Mapped[str] = mapped_column(Text, nullable=False)
    supporting_evidence_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    recommendation_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)

    # Independent deterministic safety validation
    safety_approved: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    safety_reasons_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    risks_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")

    # Explicit human approval (never autonomous)
    approval_status: Mapped[str] = mapped_column(String(30), nullable=False, default="pending", index=True)
    approved_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    approved_fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)

    # Execution & application-level outcome verification
    execution_status: Mapped[str] = mapped_column(String(30), nullable=False, default="not_executed", index=True)
    app_verification_status: Mapped[str | None] = mapped_column(String(30), nullable=True, index=True)
    app_verification_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    outcome_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)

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

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class ObservabilityBase(DeclarativeBase):
    pass


class IncidentRecord(ObservabilityBase):
    __tablename__ = "incident_records"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    tenant_id: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)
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
    processing_claim_owner: Mapped[str | None] = mapped_column(String(120), nullable=True)
    processing_claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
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
    tenant_id: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)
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

    # Explicit approval (human:<operator> or autonomy:<policy_version>)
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


class RecoveryAuthorization(ObservabilityBase):
    """Single-use, short-lived authorization issued exclusively by the deterministic safety layer."""

    __tablename__ = "recovery_authorizations"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    decision_id: Mapped[int] = mapped_column(
        ForeignKey("recovery_decision_records.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incident_records.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    tenant_id: Mapped[str] = mapped_column(String(100), nullable=False, default="default", index=True)
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    target_service: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    requested_replicas: Mapped[int | None] = mapped_column(Integer, nullable=True)
    evidence_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    risk_policy_version: Mapped[str] = mapped_column(String(40), nullable=False)
    risk_level: Mapped[str] = mapped_column(String(30), nullable=False)
    authorized_by: Mapped[str] = mapped_column(String(120), nullable=False)  # autonomy:<ver> | human:<user>
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="issued", index=True)
    issued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class RecoveryTargetLock(ObservabilityBase):
    """Enforces at most one active recovery action per target service."""

    __tablename__ = "recovery_target_locks"

    target_service: Mapped[str] = mapped_column(String(100), primary_key=True)
    incident_id: Mapped[int] = mapped_column(Integer, nullable=False)
    authorization_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    locked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class CircuitBreakerState(ObservabilityBase):
    """Tracks consecutive failed/harmful recoveries per target to halt recovery loops."""

    __tablename__ = "circuit_breaker_states"

    target_service: Mapped[str] = mapped_column(String(100), primary_key=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    is_open: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    opened_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cooldown_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )


class EscalationRecord(ObservabilityBase):
    """Tenant-isolated escalation record linked to incidents and Notification Service delivery."""

    __tablename__ = "escalation_records"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    tenant_id: Mapped[str] = mapped_column(String(100), nullable=False, default="default", index=True)
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incident_records.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    tenant_id: Mapped[str] = mapped_column(String(100), nullable=False, default="default", index=True)
    decision_id: Mapped[int | None] = mapped_column(
        ForeignKey("recovery_decision_records.id", ondelete="SET NULL"),
        nullable=True,
    )
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    team: Mapped[str] = mapped_column(String(50), nullable=False, index=True)  # devops|sre|database|engineering
    target_service: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="open", index=True)
    assigned_to: Mapped[str | None] = mapped_column(String(120), nullable=True)
    acknowledged_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    human_verification_status: Mapped[str | None] = mapped_column(String(30), nullable=True)
    summary_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    notification_status: Mapped[str] = mapped_column(String(30), nullable=False, default="pending")
    notification_reference: Mapped[str | None] = mapped_column(String(150), nullable=True)
    notification_claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    notification_retry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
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

    audit_logs: Mapped[list["EscalationAuditLog"]] = relationship(
        back_populates="escalation",
        cascade="all, delete-orphan",
    )


class EscalationAuditLog(ObservabilityBase):
    """Immutable audit trail for escalation lifecycle changes."""

    __tablename__ = "escalation_audit_logs"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    escalation_id: Mapped[int] = mapped_column(
        ForeignKey("escalation_records.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    tenant_id: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    event_type: Mapped[str] = mapped_column(String(50), nullable=False)
    actor: Mapped[str] = mapped_column(String(120), nullable=False)
    details: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    escalation: Mapped["EscalationRecord"] = relationship(back_populates="audit_logs")


class AnomalyFinding(ObservabilityBase):
    """Records rule-based and ML anomaly detection findings from live telemetry."""

    __tablename__ = "anomaly_findings"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    tenant_id: Mapped[str] = mapped_column(String(100), nullable=False, default="default", index=True)
    affected_service: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    detector_source: Mapped[str] = mapped_column(String(30), nullable=False)  # ml_model | rule_baseline
    anomaly_score: Mapped[float] = mapped_column(Float, nullable=False)
    is_anomaly: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    anomaly_type: Mapped[str] = mapped_column(String(100), nullable=False)
    metrics_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    detection_latency_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    incident_id: Mapped[int | None] = mapped_column(
        ForeignKey("incident_records.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )


class AutonomyPolicyRecord(ObservabilityBase):
    """Persisted dashboard-configurable autonomy policy, bounded by server-enforced maximums."""

    __tablename__ = "autonomy_policy_configs"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    tenant_id: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    autonomy_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    enabled_pairs_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    cooldown_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    max_retries: Mapped[int] = mapped_column(Integer, nullable=False, default=2)
    max_replicas: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    kill_switch: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    updated_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )


class SystemStoryEvent(ObservabilityBase):
    """Append-only, tenant-scoped event log for Live System Story."""

    __tablename__ = "system_story_events"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    tenant_id: Mapped[str] = mapped_column(String(100), nullable=False, default="default", index=True)
    incident_id: Mapped[int | None] = mapped_column(
        ForeignKey("incident_records.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    node: Mapped[str] = mapped_column(String(100), nullable=False)
    event_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="info")
    source: Mapped[str | None] = mapped_column(String(40), nullable=True)
    detail: Mapped[str] = mapped_column(Text, nullable=False, default="")
    idempotency_key: Mapped[str | None] = mapped_column(String(250), nullable=True, unique=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

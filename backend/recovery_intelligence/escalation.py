"""Tenant-isolated Escalation Manager reusing the existing Notification Service."""

import json
import logging
import os
import time
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from sqlalchemy import select, update

from backend.observability.incidents import (
    EscalationAuditLog,
    EscalationRecord,
    IncidentRecord,
    RecoveryDecisionRecord,
)
from backend.recovery_intelligence.evidence import OperationalEvidence
from backend.recovery_intelligence.verifier import verify_application_outcome

logger = logging.getLogger(__name__)

# Default team routing by root cause / affected service (overridable via ESCALATION_TEAMS_JSON).
DEFAULT_TEAM_ROUTES: dict[str, str] = {
    "database_saturation": "database",
    "external_api_degradation": "engineering",
    "false_recovery_persistent_app_failure": "sre",
    "kafka_consumer_backlog": "devops",
    "worker_or_process_crash": "devops",
}

DEFAULT_SERVICE_TEAM: dict[str, str] = {
    "db": "database",
    "integration-service": "engineering",
    "api-gateway": "sre",
    "auth-service": "engineering",
    "project-task-service": "engineering",
    "background-job-service": "devops",
    "background-job-worker": "devops",
    "background-job-scheduler": "devops",
    "notification-service": "devops",
}


def _load_team_config() -> dict[str, Any]:
    raw = os.getenv("ESCALATION_TEAMS_JSON", "").strip()
    if not raw:
        return {}
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except ValueError:
        logger.warning("Invalid ESCALATION_TEAMS_JSON; using defaults")
        return {}


def resolve_team_and_recipient(
    tenant_id: str,
    target_service: str,
    diagnosed_root_cause: str,
    severity: str,
) -> tuple[str, int | None, str | None]:
    """Return (team_name, user_id, recipient_email) strictly within the tenant's own config."""
    cfg = _load_team_config()
    tenant_cfg = cfg.get(tenant_id) if isinstance(cfg.get(tenant_id), dict) else {}
    if not isinstance(tenant_cfg, dict):
        tenant_cfg = {}

    if severity.lower() == "critical" and diagnosed_root_cause in {"false_recovery_persistent_app_failure"}:
        team = "sre"
    else:
        team = (
            DEFAULT_TEAM_ROUTES.get(diagnosed_root_cause)
            or DEFAULT_SERVICE_TEAM.get(target_service)
            or "sre"
        )

    team_entry = tenant_cfg.get(team, {}) if isinstance(tenant_cfg.get(team), dict) else {}
    raw_uid = team_entry.get("user_id")
    user_id = int(raw_uid) if raw_uid is not None else None
    recipient_email = team_entry.get("email") or None
    return team, user_id, recipient_email


def _dispatch_via_notification_service(
    user_id: int,
    recipient_email: str | None,
    title: str,
    message: str,
    notification_url: str | None = None,
    service_token: str | None = None,
    max_attempts: int = 3,
    backoff_seconds: float = 0.2,
) -> tuple[str, str | None]:
    """Send escalation notification exclusively through the existing Notification Service with bounded retries."""
    base_url = (notification_url or os.getenv("NOTIFICATION_SERVICE_URL", "http://notification-service:8000")).rstrip("/")
    token = (service_token if service_token is not None else os.getenv("SERVICE_API_KEY", "")).strip()

    headers: dict[str, str] = {"Content-Type": "application/json"}
    if token:
        headers["X-Service-Token"] = token

    payload = {
        "user_id": user_id,
        "recipient_email": recipient_email,
        "title": title[:200],
        "message": message,
    }

    last_ref = "unknown_error"
    for attempt in range(1, max(1, max_attempts) + 1):
        try:
            with httpx.Client(timeout=5.0) as client:
                resp = client.post(f"{base_url}/notifications", headers=headers, json=payload)
            if resp.status_code in {200, 201}:
                data = resp.json()
                return "sent", f"notification:{data.get('id')}"
            logger.warning("Notification Service returned HTTP %s for escalation (attempt %s)", resp.status_code, attempt)
            last_ref = f"http_{resp.status_code}"
            if resp.status_code < 500 and resp.status_code != 429:
                break
        except Exception as exc:
            logger.warning("Failed to dispatch escalation via Notification Service (attempt %s): %s", attempt, type(exc).__name__)
            last_ref = type(exc).__name__
        if attempt < max_attempts and backoff_seconds > 0:
            time.sleep(backoff_seconds * attempt)
    return "failed", last_ref


def retry_failed_escalation_notifications(session_factory, notify_fn=None) -> int:
    """Atomically claim and retry dispatching notifications for pending/failed escalations."""
    dispatcher = notify_fn or _dispatch_via_notification_service
    retried_ok = 0
    now = datetime.now(timezone.utc)
    stale_claim_cutoff = now - timedelta(seconds=60)
    db = session_factory()
    try:
        candidates = db.scalars(
            select(EscalationRecord).where(
                EscalationRecord.notification_status.in_(["pending", "failed"]),
                EscalationRecord.status.in_(["open", "acknowledged"]),
            )
        ).all()
        for esc in candidates:
            # Atomic lease claim to prevent duplicate concurrent notification delivery.
            claim = db.execute(
                update(EscalationRecord)
                .where(
                    EscalationRecord.id == esc.id,
                    EscalationRecord.notification_status.in_(["pending", "failed"]),
                    (
                        EscalationRecord.notification_claimed_at.is_(None)
                        | (EscalationRecord.notification_claimed_at <= stale_claim_cutoff)
                    ),
                )
                .values(
                    notification_claimed_at=now,
                    notification_retry_count=EscalationRecord.notification_retry_count + 1,
                )
            )
            db.commit()
            if claim.rowcount != 1:
                continue

            summary = json.loads(esc.summary_json or "{}")
            _, user_id, recipient_email = resolve_team_and_recipient(
                esc.tenant_id,
                esc.target_service,
                summary.get("diagnosed_root_cause", ""),
                esc.severity,
            )
            if notify_fn is None and user_id is None and not recipient_email:
                db.refresh(esc)
                esc.notification_status = "unconfigured"
                esc.notification_claimed_at = None
                db.commit()
                continue
            title = f"[ESCALATION #{esc.id}] {esc.severity.upper()}: {esc.target_service}"
            status, ref = dispatcher(user_id or 0, recipient_email, title, esc.summary_json)
            db.refresh(esc)
            esc.notification_status = status
            esc.notification_reference = ref
            esc.notification_claimed_at = None
            db.add(
                EscalationAuditLog(
                    escalation_id=esc.id,
                    tenant_id=esc.tenant_id,
                    event_type="notification_retry",
                    actor="system",
                    details=f"status={status} ref={ref} retry={esc.notification_retry_count}",
                )
            )
            db.commit()
            if status == "sent":
                retried_ok += 1
        return retried_ok
    finally:
        db.close()


def create_escalation(
    incident_id: int,
    session_factory,
    reason: str,
    diagnosed_root_cause: str,
    evidence: dict[str, Any] | None = None,
    rejected_actions: list[str] | None = None,
    attempted_recoveries: list[dict[str, Any]] | None = None,
    decision_id: int | None = None,
    tenant_id: str | None = None,
    notify_fn=None,
) -> EscalationRecord:
    """Create a tenant-isolated escalation record with full audit context and notify team."""
    db = session_factory()
    try:
        incident = db.get(IncidentRecord, incident_id)
        if incident is None:
            raise ValueError(f"Incident {incident_id} not found")

        effective_tenant = (tenant_id or incident.tenant_id or "default").strip()
        if incident.tenant_id and tenant_id and incident.tenant_id != tenant_id:
            raise PermissionError("Cross-tenant escalation access denied")

        team, user_id, recipient_email = resolve_team_and_recipient(
            tenant_id=effective_tenant,
            target_service=incident.affected_service,
            diagnosed_root_cause=diagnosed_root_cause,
            severity=incident.severity,
        )

        # Deduplicate active open/acknowledged escalation for the same incident+tenant.
        existing = db.scalar(
            select(EscalationRecord).where(
                EscalationRecord.incident_id == incident_id,
                EscalationRecord.tenant_id == effective_tenant,
                EscalationRecord.status.in_(["open", "acknowledged"]),
            )
        )
        if existing is not None:
            return existing

        summary = {
            "reason": reason,
            "diagnosed_root_cause": diagnosed_root_cause,
            "evidence": evidence or {},
            "rejected_actions": rejected_actions or [],
            "attempted_recoveries": attempted_recoveries or [],
        }

        esc = EscalationRecord(
            tenant_id=effective_tenant,
            incident_id=incident_id,
            decision_id=decision_id,
            severity=incident.severity,
            team=team,
            target_service=incident.affected_service,
            status="open",
            summary_json=json.dumps(summary, default=str),
            notification_status="pending",
        )
        db.add(esc)
        db.commit()
        db.refresh(esc)

        db.add(
            EscalationAuditLog(
                escalation_id=esc.id,
                tenant_id=effective_tenant,
                event_type="created",
                actor="system:escalation_manager",
                details=f"Escalated to team '{team}': {reason}",
            )
        )
        db.commit()

        title = f"[{esc.severity.upper()}] {esc.target_service}: {diagnosed_root_cause}"
        body = (
            f"Tenant: {effective_tenant}\n"
            f"Team: {team}\n"
            f"Incident: #{incident_id}\n"
            f"Service: {esc.target_service}\n"
            f"Root cause: {diagnosed_root_cause}\n"
            f"Reason: {reason}\n"
            f"Rejected actions: {', '.join(rejected_actions or []) or 'none'}\n"
            f"Attempted recoveries: {len(attempted_recoveries or [])}\n"
        )
        if notify_fn is None and user_id is None and not recipient_email:
            notif_status, notif_ref = "unconfigured", "no_tenant_recipient_configured"
        else:
            dispatcher = notify_fn or _dispatch_via_notification_service
            notif_status, notif_ref = dispatcher(user_id or 0, recipient_email, title, body)
        esc.notification_status = notif_status
        esc.notification_reference = notif_ref
        db.add(
            EscalationAuditLog(
                escalation_id=esc.id,
                tenant_id=effective_tenant,
                event_type="notification_dispatch",
                actor="system:notification_service",
                details=f"status={notif_status} ref={notif_ref}",
            )
        )
        db.commit()
        db.refresh(esc)
        return esc
    finally:
        db.close()


def _get_tenant_escalation(db, escalation_id: int, tenant_id: str) -> EscalationRecord:
    esc = db.get(EscalationRecord, escalation_id)
    if esc is None:
        raise ValueError(f"Escalation {escalation_id} not found")
    if esc.tenant_id != tenant_id:
        raise PermissionError("Cross-tenant escalation access denied")
    return esc


def acknowledge_escalation(
    escalation_id: int,
    tenant_id: str,
    actor: str,
    session_factory,
) -> EscalationRecord:
    db = session_factory()
    try:
        esc = _get_tenant_escalation(db, escalation_id, tenant_id)
        esc.status = "acknowledged"
        esc.acknowledged_by = actor.strip()
        esc.acknowledged_at = datetime.now(timezone.utc)
        db.add(
            EscalationAuditLog(
                escalation_id=esc.id,
                tenant_id=tenant_id,
                event_type="acknowledged",
                actor=actor.strip(),
                details="Escalation acknowledged",
            )
        )
        db.commit()
        db.refresh(esc)
        return esc
    finally:
        db.close()


def assign_escalation(
    escalation_id: int,
    tenant_id: str,
    assignee: str,
    actor: str,
    session_factory,
) -> EscalationRecord:
    db = session_factory()
    try:
        esc = _get_tenant_escalation(db, escalation_id, tenant_id)
        esc.assigned_to = assignee.strip()
        db.add(
            EscalationAuditLog(
                escalation_id=esc.id,
                tenant_id=tenant_id,
                event_type="assigned",
                actor=actor.strip(),
                details=f"Assigned to {assignee.strip()}",
            )
        )
        db.commit()
        db.refresh(esc)
        return esc
    finally:
        db.close()


def update_escalation_investigation(
    escalation_id: int,
    tenant_id: str,
    status: str,
    actor: str,
    session_factory,
    note: str = "",
) -> EscalationRecord:
    allowed = {"acknowledged", "investigating"}
    norm_status = (status or "").strip().lower()
    if norm_status not in allowed:
        raise ValueError(f"Unsupported investigation status '{status}'. Allowed: {sorted(allowed)}")
    db = session_factory()
    try:
        esc = _get_tenant_escalation(db, escalation_id, tenant_id)
        if esc.status == "resolved":
            raise ValueError("Cannot update investigation status on a resolved escalation")
        esc.status = norm_status
        if esc.acknowledged_by is None:
            esc.acknowledged_by = actor.strip()
            esc.acknowledged_at = datetime.now(timezone.utc)
        detail = f"Status set to {norm_status}" + (f": {note.strip()[:500]}" if note.strip() else "")
        db.add(
            EscalationAuditLog(
                escalation_id=esc.id,
                tenant_id=tenant_id,
                event_type="investigation_updated",
                actor=actor.strip(),
                details=detail,
            )
        )
        db.commit()
        db.refresh(esc)
        return esc
    finally:
        db.close()


def resolve_escalation(
    escalation_id: int,
    tenant_id: str,
    actor: str,
    session_factory,
    post_evidence: OperationalEvidence | None = None,
    pod_ready: bool = True,
    pre_evidence: OperationalEvidence | None = None,
    resolution_note: str = "",
    verified_status: str | None = None,
) -> EscalationRecord:
    """Resolve escalation and optionally verify human-assisted recovery outcome."""
    db = session_factory()
    try:
        esc = _get_tenant_escalation(db, escalation_id, tenant_id)
        verification_status = "inconclusive"
        if post_evidence is not None:
            outcome = verify_application_outcome(post_evidence, pod_ready=pod_ready, pre_evidence=pre_evidence)
            verification_status = outcome.status
            if not outcome.verified:
                db.add(
                    EscalationAuditLog(
                        escalation_id=esc.id,
                        tenant_id=tenant_id,
                        event_type="verification_failed",
                        actor=actor.strip(),
                        details=outcome.summary,
                    )
                )
                esc.human_verification_status = verification_status
                db.commit()
                db.refresh(esc)
                return esc
        else:
            verified_record = db.scalar(
                select(RecoveryDecisionRecord.id).where(
                    RecoveryDecisionRecord.incident_id == esc.incident_id,
                    RecoveryDecisionRecord.outcome_verified.is_(True),
                )
            )
            if verified_status != "passed" or verified_record is None:
                db.add(
                    EscalationAuditLog(
                        escalation_id=esc.id,
                        tenant_id=tenant_id,
                        event_type="verification_failed",
                        actor=actor.strip(),
                        details="Application-level recovery verification is required before resolution.",
                    )
                )
                esc.human_verification_status = "inconclusive"
                db.commit()
                db.refresh(esc)
                return esc
            verification_status = "passed"

        now = datetime.now(timezone.utc)
        esc.status = "resolved"
        esc.resolved_by = actor.strip()
        esc.resolved_at = now
        esc.human_verification_status = verification_status

        incident = db.get(IncidentRecord, esc.incident_id)
        if incident is not None and verification_status == "passed":
            incident.status = "resolved"
            incident.resolved_at = now

        note_suffix = f" | note={resolution_note.strip()[:500]}" if resolution_note.strip() else ""
        db.add(
            EscalationAuditLog(
                escalation_id=esc.id,
                tenant_id=tenant_id,
                event_type="resolved",
                actor=actor.strip(),
                details=f"Resolved (human_verification_status={verification_status}){note_suffix}",
            )
        )
        db.commit()
        db.refresh(esc)
        return esc
    finally:
        db.close()


def list_escalations(tenant_id: str, session_factory) -> list[EscalationRecord]:
    db = session_factory()
    try:
        return list(
            db.scalars(
                select(EscalationRecord)
                .where(EscalationRecord.tenant_id == tenant_id)
                .order_by(EscalationRecord.id.desc())
            ).all()
        )
    finally:
        db.close()

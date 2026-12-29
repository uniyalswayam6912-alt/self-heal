"""Execution safeguards & single-use short-lived authorization tokens."""

import hashlib
import os
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError

from backend.observability.incidents import (
    CircuitBreakerState,
    RecoveryAuthorization,
    RecoveryHistory,
    RecoveryTargetLock,
)

DEFAULT_AUTH_TTL_SECONDS = int(os.getenv("RECOVERY_AUTH_TTL_SECONDS", "120"))
DEFAULT_GLOBAL_RATE_LIMIT_PER_HOUR = int(os.getenv("RECOVERY_GLOBAL_RATE_LIMIT_PER_HOUR", "10"))
DEFAULT_CIRCUIT_BREAKER_THRESHOLD = int(os.getenv("RECOVERY_CIRCUIT_BREAKER_THRESHOLD", "2"))
DEFAULT_CIRCUIT_BREAKER_COOLDOWN_SECONDS = int(os.getenv("RECOVERY_CIRCUIT_BREAKER_COOLDOWN_SECONDS", "300"))
DEFAULT_LOCK_TTL_SECONDS = int(os.getenv("RECOVERY_LOCK_TTL_SECONDS", "180"))


def is_kill_switch_active() -> bool:
    return os.getenv("RECOVERY_KILL_SWITCH", "false").strip().lower() == "true"


def hash_auth_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class IssuedAuthorization:
    authorization_id: int
    raw_token: str
    expires_at: datetime


def check_global_rate_limit(db, max_per_hour: int | None = None, now: datetime | None = None) -> tuple[bool, str]:
    limit = DEFAULT_GLOBAL_RATE_LIMIT_PER_HOUR if max_per_hour is None else max_per_hour
    current_time = now or datetime.now(timezone.utc)
    cutoff = current_time - timedelta(hours=1)
    recent_count = (
        db.scalar(
            select(func.count(RecoveryHistory.id)).where(
                RecoveryHistory.started_at >= cutoff,
            )
        )
        or 0
    )
    if recent_count >= limit:
        return False, f"Global recovery rate limit reached ({recent_count}/{limit} in last hour)"
    return True, "ok"


def check_circuit_breaker(db, target_service: str, now: datetime | None = None) -> tuple[bool, str]:
    current_time = now or datetime.now(timezone.utc)
    cb = db.get(CircuitBreakerState, target_service)
    if cb is None or not cb.is_open:
        return True, "ok"
    if cb.cooldown_until is not None:
        cd = cb.cooldown_until if cb.cooldown_until.tzinfo else cb.cooldown_until.replace(tzinfo=timezone.utc)
        if current_time >= cd:
            cb.is_open = False
            cb.consecutive_failures = 0
            cb.cooldown_until = None
            cb.last_reason = "Circuit breaker cooldown expired"
            db.commit()
            return True, "ok"
        remaining = int((cd - current_time).total_seconds())
        return False, f"Circuit breaker OPEN for '{target_service}' ({remaining}s remaining): {cb.last_reason or 'repeated failures'}"
    return False, f"Circuit breaker OPEN for '{target_service}'"


def record_circuit_breaker_outcome(
    db,
    target_service: str,
    success: bool,
    reason: str = "",
    threshold: int | None = None,
    cooldown_seconds: int | None = None,
    now: datetime | None = None,
) -> None:
    current_time = now or datetime.now(timezone.utc)
    max_failures = DEFAULT_CIRCUIT_BREAKER_THRESHOLD if threshold is None else threshold
    cd_seconds = DEFAULT_CIRCUIT_BREAKER_COOLDOWN_SECONDS if cooldown_seconds is None else cooldown_seconds

    cb = db.get(CircuitBreakerState, target_service)
    if cb is None:
        cb = CircuitBreakerState(target_service=target_service, consecutive_failures=0, is_open=False)
        db.add(cb)

    if success:
        cb.consecutive_failures = 0
        cb.is_open = False
        cb.opened_at = None
        cb.cooldown_until = None
        cb.last_reason = None
    else:
        cb.consecutive_failures += 1
        cb.last_reason = (reason or "recovery failed")[:500]
        if cb.consecutive_failures >= max_failures:
            cb.is_open = True
            cb.opened_at = current_time
            cb.cooldown_until = current_time + timedelta(seconds=cd_seconds)
    db.commit()


def acquire_target_lock(
    db,
    target_service: str,
    incident_id: int,
    authorization_id: int | None = None,
    ttl_seconds: int | None = None,
    now: datetime | None = None,
) -> bool:
    """Atomically acquire a single-action-per-target lock."""
    current_time = now or datetime.now(timezone.utc)
    lease = DEFAULT_LOCK_TTL_SECONDS if ttl_seconds is None else ttl_seconds
    expires_at = current_time + timedelta(seconds=lease)

    existing = db.get(RecoveryTargetLock, target_service)
    if existing is not None:
        exp = existing.expires_at if existing.expires_at.tzinfo else existing.expires_at.replace(tzinfo=timezone.utc)
        if exp > current_time:
            return False
        # Lease expired: re-acquire atomically ONLY if still expired (prevents TOCTOU race).
        res = db.execute(
            update(RecoveryTargetLock)
            .where(
                RecoveryTargetLock.target_service == target_service,
                RecoveryTargetLock.expires_at <= current_time,
            )
            .values(
                incident_id=incident_id,
                authorization_id=authorization_id,
                locked_at=current_time,
                expires_at=expires_at,
            )
        )
        db.commit()
        return res.rowcount == 1

    db.add(
        RecoveryTargetLock(
            target_service=target_service,
            incident_id=incident_id,
            authorization_id=authorization_id,
            locked_at=current_time,
            expires_at=expires_at,
        )
    )
    try:
        db.commit()
        return True
    except IntegrityError:
        db.rollback()
        return False


def release_target_lock(db, target_service: str, incident_id: int | None = None) -> None:
    existing = db.get(RecoveryTargetLock, target_service)
    if existing is None:
        return
    if incident_id is not None and existing.incident_id != incident_id:
        return
    db.delete(existing)
    db.commit()


def issue_authorization(
    db,
    decision_id: int,
    incident_id: int,
    action: str,
    target_service: str,
    requested_replicas: int | None,
    evidence_fingerprint: str,
    risk_policy_version: str,
    risk_level: str,
    authorized_by: str,
    tenant_id: str = "default",
    ttl_seconds: int | None = None,
    now: datetime | None = None,
) -> IssuedAuthorization:
    """Issue a single-use, short-lived authorization token bound to exact tenant/incident/action/target/evidence."""
    current_time = now or datetime.now(timezone.utc)
    ttl = DEFAULT_AUTH_TTL_SECONDS if ttl_seconds is None else ttl_seconds
    raw_token = secrets.token_urlsafe(32)
    auth = RecoveryAuthorization(
        token_hash=hash_auth_token(raw_token),
        decision_id=decision_id,
        incident_id=incident_id,
        tenant_id=(tenant_id or "default"),
        action=action,
        target_service=target_service,
        requested_replicas=requested_replicas,
        evidence_fingerprint=evidence_fingerprint,
        risk_policy_version=risk_policy_version,
        risk_level=risk_level,
        authorized_by=authorized_by,
        status="issued",
        issued_at=current_time,
        expires_at=current_time + timedelta(seconds=ttl),
    )
    db.add(auth)
    db.commit()
    db.refresh(auth)
    return IssuedAuthorization(
        authorization_id=auth.id,
        raw_token=raw_token,
        expires_at=auth.expires_at,
    )


def consume_authorization_atomically(
    db,
    raw_token: str,
    incident_id: int,
    action: str,
    target_service: str,
    requested_replicas: int | None,
    evidence_fingerprint: str,
    tenant_id: str | None = None,
    now: datetime | None = None,
) -> tuple[bool, str, int | None]:
    """Atomically verify and consume a single-use authorization token.

    Returns (ok, reason, authorization_id).
    """
    if not raw_token:
        return False, "Authorization token is required", None

    current_time = now or datetime.now(timezone.utc)
    t_hash = hash_auth_token(raw_token)

    stmt = (
        update(RecoveryAuthorization)
        .where(
            RecoveryAuthorization.token_hash == t_hash,
            RecoveryAuthorization.status == "issued",
            RecoveryAuthorization.incident_id == incident_id,
            RecoveryAuthorization.action == action,
            RecoveryAuthorization.target_service == target_service,
            RecoveryAuthorization.evidence_fingerprint == evidence_fingerprint,
            RecoveryAuthorization.expires_at > current_time,
        )
        .values(status="consumed", consumed_at=current_time)
    )
    if tenant_id is not None:
        stmt = stmt.where(RecoveryAuthorization.tenant_id == tenant_id)
    if requested_replicas is None:
        stmt = stmt.where(RecoveryAuthorization.requested_replicas.is_(None))
    else:
        stmt = stmt.where(RecoveryAuthorization.requested_replicas == requested_replicas)

    result = db.execute(stmt)
    db.commit()
    if result.rowcount == 1:
        auth = db.scalar(select(RecoveryAuthorization).where(RecoveryAuthorization.token_hash == t_hash))
        return True, "Authorization consumed", (auth.id if auth else None)

    existing = db.scalar(select(RecoveryAuthorization).where(RecoveryAuthorization.token_hash == t_hash))
    if existing is None:
        return False, "Authorization token not found", None
    if existing.status != "issued":
        return False, f"Authorization token already {existing.status} (single-use violation)", existing.id
    exp = existing.expires_at if existing.expires_at.tzinfo else existing.expires_at.replace(tzinfo=timezone.utc)
    if exp <= current_time:
        existing.status = "expired"
        db.commit()
        return False, "Authorization token expired", existing.id
    return False, "Authorization token does not match incident/action/target/replicas/evidence fingerprint", existing.id

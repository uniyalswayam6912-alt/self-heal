"""Private HTTP surface for actions that must execute in the Recovery Coordinator."""

import hmac
import json
import logging
import os
import threading
import time
from datetime import datetime, timedelta, timezone
from uuid import uuid4
from contextlib import asynccontextmanager

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel
from sqlalchemy import create_engine, select, update
from sqlalchemy.orm import sessionmaker

from backend.observability.incidents import AutonomyPolicyRecord, IncidentRecord, RecoveryDecisionRecord
from backend.recovery_coordinator.coordinator import RecoveryCoordinator
from backend.recovery_coordinator.policies import PolicyConfig

logger = logging.getLogger("recovery-coordinator.api")
_SESSION_FACTORY = None


def _session_factory():
    global _SESSION_FACTORY
    if _SESSION_FACTORY is None:
        engine = create_engine(os.environ["DATABASE_URL"], pool_pre_ping=True)
        _SESSION_FACTORY = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    return _SESSION_FACTORY


class LabRecoveryRequest(BaseModel):
    incident_id: int
    tenant_id: str
    metrics_override: dict[str, float] | None = None
    app_signals_override: dict[str, object] | None = None


class ApprovedExecutionRequest(BaseModel):
    decision_id: int
    tenant_id: str
    authorization_token: str | None = None


def _run_detection_loop() -> None:
    coordinator = RecoveryCoordinator(session_factory=_session_factory())
    poll_seconds = float(os.getenv("RECOVERY_POLL_SECONDS", "15"))
    logger.info("Recovery Coordinator started (namespace=%s)", coordinator.k8s_client.namespace)
    while True:
        try:
            coordinator.run_once()
        except Exception:
            logger.exception("Recovery Coordinator cycle failed")
        time.sleep(poll_seconds)


@asynccontextmanager
async def lifespan(app: FastAPI):
    threading.Thread(target=_run_detection_loop, name="recovery-poller", daemon=True).start()
    yield


app = FastAPI(title="Self-Heal Recovery Coordinator", lifespan=lifespan)


def _authorize(service_token: str | None) -> None:
    expected = os.getenv("SERVICE_API_KEY", "").strip()
    if not expected:
        raise HTTPException(status_code=503, detail="Recovery Coordinator service credentials are not configured")
    if not expected.isascii() or any(ord(char) < 33 or ord(char) > 126 for char in expected):
        raise HTTPException(status_code=503, detail="Recovery Coordinator service credentials have invalid encoding")
    if not service_token or not service_token.isascii() or not hmac.compare_digest(service_token, expected):
        raise HTTPException(status_code=401, detail="Invalid service credentials")


@app.post("/internal/lab/recover")
def recover_lab_incident(
    request: LabRecoveryRequest,
    x_service_token: str | None = Header(default=None, alias="X-Service-Token"),
):
    _authorize(x_service_token)
    sf = _session_factory()
    db = sf()
    try:
        incident = db.get(IncidentRecord, request.incident_id)
        if incident is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        if incident.tenant_id != request.tenant_id:
            raise HTTPException(status_code=403, detail="Incident tenant mismatch")
        if incident.status == "resolved":
            verified = db.scalar(
                select(RecoveryDecisionRecord.id).where(
                    RecoveryDecisionRecord.incident_id == incident.id,
                    RecoveryDecisionRecord.outcome_verified.is_(True),
                )
            )
            try:
                simulation_metadata = json.loads(incident.description or "{}")
                is_lab_incident = bool(simulation_metadata.get("simulated"))
            except (TypeError, ValueError, AttributeError):
                is_lab_incident = False
            detected_at = incident.detected_at
            if detected_at is not None and detected_at.tzinfo is None:
                detected_at = detected_at.replace(tzinfo=timezone.utc)
            age_seconds = (
                (datetime.now(timezone.utc) - detected_at).total_seconds()
                if detected_at is not None
                else float("inf")
            )
            max_incident_age = max(0, int(os.getenv("EVIDENCE_MAX_AGE_SECONDS", "120")))
            if verified is not None or not is_lab_incident or not 0 <= age_seconds <= max_incident_age:
                raise HTTPException(status_code=409, detail="Incident is already resolved")
            # Fault expiry is not recovery verification. Repair a stale resolved state on a
            # simulation incident, then let the normal active checks and safety gates run.
            incident.status = "open"
            incident.resolved_at = None
            db.commit()
        elif incident.status == "failed":
            raise HTTPException(status_code=409, detail="Failed incident cannot enter Recovery Lab recovery")
    finally:
        db.close()

    coordinator = RecoveryCoordinator(session_factory=sf)
    owner = f"recovery-lab-{uuid4()}"
    claimed_at = datetime.now(timezone.utc)
    stale_cutoff = claimed_at - timedelta(seconds=120)
    claim_db = sf()
    try:
        claim_result = claim_db.execute(
            update(IncidentRecord)
            .where(
                IncidentRecord.id == request.incident_id,
                IncidentRecord.status.in_(["open", "recovering"]),
                (
                    IncidentRecord.processing_claim_owner.is_(None)
                    | (IncidentRecord.processing_claimed_at <= stale_cutoff)
                ),
            )
            .values(processing_claim_owner=owner, processing_claimed_at=claimed_at)
        )
        claim_db.commit()
        claimed = claim_result.rowcount == 1
    finally:
        claim_db.close()
    if not claimed:
        return {
            "incident_id": request.incident_id,
            "status": "in_progress",
            "reason": "Coordinator is already processing this incident.",
        }

    from backend.recovery_intelligence.service import run_autonomous_recovery

    try:
        return run_autonomous_recovery(
            incident_id=request.incident_id,
            session_factory=sf,
            coordinator=coordinator,
            metrics_override=request.metrics_override,
            app_signals_override=request.app_signals_override,
        )
    finally:
        release_db = sf()
        try:
            release_db.execute(
                update(IncidentRecord)
                .where(
                    IncidentRecord.id == request.incident_id,
                    IncidentRecord.processing_claim_owner == owner,
                )
                .values(processing_claim_owner=None, processing_claimed_at=None)
            )
            release_db.commit()
        finally:
            release_db.close()


@app.post("/internal/decisions/execute")
def execute_approved_recovery(
    request: ApprovedExecutionRequest,
    x_service_token: str | None = Header(default=None, alias="X-Service-Token"),
):
    _authorize(x_service_token)
    sf = _session_factory()
    db = sf()
    try:
        decision = db.get(RecoveryDecisionRecord, request.decision_id)
        if decision is None:
            raise HTTPException(status_code=404, detail="Decision not found")
        if decision.tenant_id != request.tenant_id:
            raise HTTPException(status_code=403, detail="Decision tenant mismatch")
        policy = db.query(AutonomyPolicyRecord).filter_by(tenant_id=request.tenant_id).first()
        if policy is not None and policy.kill_switch:
            raise HTTPException(status_code=409, detail="Recovery kill switch is active for tenant")
        policy_config = PolicyConfig() if policy is None else PolicyConfig(
            cooldown_seconds=max(30, min(policy.cooldown_seconds, 3600)),
            max_retries=max(1, min(policy.max_retries, 2)),
            max_replicas=max(1, min(policy.max_replicas, 5)),
        )
    finally:
        db.close()

    from backend.recovery_intelligence.service import execute_approved_decision

    return execute_approved_decision(
        decision_id=request.decision_id,
        session_factory=sf,
        coordinator=RecoveryCoordinator(session_factory=sf, policy_config=policy_config),
        authorization_token=request.authorization_token,
    )

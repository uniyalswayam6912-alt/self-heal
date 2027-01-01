import json
import logging
import os
import socket
import time
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import create_engine, func, select, update
from sqlalchemy.orm import sessionmaker

from backend.observability.health import check_worker_heartbeats, remove_worker_heartbeat
from backend.observability.incidents import (
    IncidentRecord,
    RecoveryDecisionRecord,
    RecoveryHistory,
)
from backend.observability.logging import configure_logging
from backend.recovery_coordinator.k8s_client import KubernetesRecoveryClient
from backend.recovery_coordinator.policies import (
    PolicyConfig,
    evaluate_policy,
)
from backend.recovery_coordinator.verifier import SERVICE_HEALTH_URLS, verify_service_health

configure_logging("recovery-coordinator")
logger = logging.getLogger(__name__)


def _build_session_factory():
    database_url = os.environ["DATABASE_URL"]
    engine = create_engine(database_url, pool_pre_ping=True)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False)


class RecoveryCoordinator:
    """Sole Kubernetes execution authority.

    Every application recovery MUST pass through Phase 5 safety validation and hold
    a single-use, short-lived RecoveryAuthorization token issued by the safety layer.
    Legacy direct Phase 4 execution without authorization is disabled.
    """

    def __init__(
        self,
        session_factory,
        k8s_client: KubernetesRecoveryClient | None = None,
        policy_config: PolicyConfig | None = None,
        prometheus_url: str | None = None,
        verifier_fn=verify_service_health,
    ):
        self.session_factory = session_factory
        self.k8s_client = k8s_client or KubernetesRecoveryClient()
        self.policy_config = policy_config or PolicyConfig()
        self.prometheus_url = (prometheus_url or os.getenv("PROMETHEUS_URL", "http://prometheus:9090")).rstrip("/")
        self.verifier_fn = verifier_fn

    def detect_unhealthy_services(self) -> list[dict]:
        """Check Prometheus active alerts and service health endpoints to open incidents."""
        detected: list[dict] = []

        try:
            with httpx.Client(timeout=3.0) as client:
                resp = client.get(f"{self.prometheus_url}/api/v1/alerts")
                if resp.status_code == 200:
                    alerts = resp.json().get("data", {}).get("alerts", [])
                    for alert in alerts:
                        if alert.get("state") != "firing":
                            continue
                        labels = alert.get("labels", {})
                        svc = labels.get("service") or labels.get("job")
                        alertname = labels.get("alertname", "prometheus_alert")
                        if svc:
                            detected.append({
                                "affected_service": svc,
                                "failure_type": "service_down" if alertname == "ServiceDown" else "service_unhealthy",
                                "severity": labels.get("severity", "high"),
                                "description": alert.get("annotations", {}).get("description", alertname),
                            })
        except Exception:
            logger.debug("Prometheus alert poll unavailable", exc_info=True)

        with httpx.Client(timeout=3.0) as client:
            for svc, url in SERVICE_HEALTH_URLS.items():
                try:
                    r = client.get(url)
                    if r.status_code != 200:
                        detected.append({
                            "affected_service": svc,
                            "failure_type": "service_unhealthy",
                            "severity": "high",
                            "description": f"{url} returned HTTP {r.status_code}",
                        })
                except httpx.RequestError as exc:
                    detected.append({
                        "affected_service": svc,
                        "failure_type": "service_down",
                        "severity": "critical",
                        "description": f"{url} unreachable: {type(exc).__name__}",
                    })

        # Separate worker replica heartbeat detection from background-job-service HTTP readiness.
        hb = check_worker_heartbeats("background-job-worker")
        if hb.get("status") in {"degraded", "unhealthy"} and hb.get("stale_workers"):
            detected.append({
                "affected_service": "background-job-worker",
                "failure_type": "worker_or_process_crash",
                "severity": "high" if hb.get("healthy_workers") else "critical",
                "description": f"Worker heartbeat stale/missing for: {', '.join(hb['stale_workers'])}",
            })

        if not detected:
            return []

        created_incidents: list[dict] = []
        seen_services: set[str] = set()
        cooldown_cutoff = datetime.now(timezone.utc) - timedelta(seconds=self.policy_config.cooldown_seconds)
        db = self.session_factory()
        try:
            for item in detected:
                svc = item["affected_service"]
                if svc in seen_services:
                    continue
                seen_services.add(svc)

                existing = db.scalar(
                    select(IncidentRecord).where(
                        IncidentRecord.affected_service == svc,
                        (
                            IncidentRecord.status.in_(["open", "recovering"])
                            | (
                                (IncidentRecord.status == "failed")
                                & (IncidentRecord.updated_at >= cooldown_cutoff)
                            )
                        ),
                    )
                )
                if existing is not None:
                    continue
                incident = IncidentRecord(
                    # Service-wide detectors have no authenticated tenant context;
                    # use the system tenant so its persisted autonomy policy applies.
                    tenant_id="default",
                    failure_type=item["failure_type"],
                    severity=item["severity"],
                    affected_service=item["affected_service"],
                    status="open",
                    description=item["description"],
                )
                db.add(incident)
                db.commit()
                db.refresh(incident)
                logger.warning(
                    "Detected incident #%s: service=%s type=%s",
                    incident.id,
                    incident.affected_service,
                    incident.failure_type,
                )
                created_incidents.append({
                    "id": incident.id,
                    "affected_service": incident.affected_service,
                    "failure_type": incident.failure_type,
                })
        finally:
            db.close()

        return created_incidents

    def process_incident(
        self,
        incident_id: int,
        approved_action: str | None = None,
        approved_replicas: int | None = None,
        decision_id: int | None = None,
        approved_fingerprint: str | None = None,
        authorization_token: str | None = None,
        evidence_fingerprint: str | None = None,
    ) -> dict:
        """Execute an authorized recovery action. Rejects any call without a valid Phase 5 authorization."""
        from backend.recovery_intelligence.evidence import OperationalEvidence
        from backend.recovery_intelligence.recommender import RecoveryRecommendation
        from backend.recovery_intelligence.safeguards import (
            acquire_target_lock,
            check_circuit_breaker,
            check_global_rate_limit,
            consume_authorization_atomically,
            is_kill_switch_active,
            record_circuit_breaker_outcome,
            release_target_lock,
        )
        from backend.recovery_intelligence.safety import validate_recommendation

        if is_kill_switch_active():
            return {
                "incident_id": incident_id,
                "status": "denied",
                "reason": "RECOVERY_KILL_SWITCH is active; all recovery executions halted",
            }

        # No legacy bypass allowed: every execution requires Phase 5 decision + single-use authorization token.
        if (
            approved_action is None
            or decision_id is None
            or not approved_fingerprint
            or not authorization_token
        ):
            return {
                "incident_id": incident_id,
                "status": "denied",
                "reason": "Direct unauthenticated/legacy execution blocked: Phase 5 decision_id, approved_action, approved_fingerprint, and authorization_token are required",
            }

        db = self.session_factory()
        lock_acquired = False
        locked_target: str | None = None
        try:
            incident = db.get(IncidentRecord, incident_id)
            if incident is None or incident.status in {"resolved", "failed"}:
                return {"incident_id": incident_id, "status": "skipped"}

            target = incident.affected_service

            # Max 2 failed attempts per incident (hard safety cap).
            incident_failed_attempts = db.scalars(
                select(RecoveryHistory).where(
                    RecoveryHistory.incident_id == incident.id,
                    RecoveryHistory.outcome == "failed",
                )
            ).all()
            if len(incident_failed_attempts) >= 2:
                incident.status = "failed"
                db.commit()
                return {
                    "incident_id": incident.id,
                    "status": "denied",
                    "reason": "Maximum failed recovery attempts (2) reached for this incident",
                }

            # Global rate limit check.
            rate_ok, rate_reason = check_global_rate_limit(db)
            if not rate_ok:
                return {"incident_id": incident.id, "status": "denied", "reason": rate_reason}

            # Circuit breaker check.
            cb_ok, cb_reason = check_circuit_breaker(db, target)
            if not cb_ok:
                return {"incident_id": incident.id, "status": "denied", "reason": cb_reason}

            # Verify Phase 5 decision record.
            record = db.get(RecoveryDecisionRecord, decision_id)
            if record is None or record.incident_id != incident.id:
                return {
                    "incident_id": incident.id,
                    "status": "denied",
                    "reason": "RecoveryDecisionRecord missing or does not belong to incident",
                }
            if (
                record.approval_status != "approved"
                or not record.safety_approved
                or record.recommended_action != approved_action
                or record.target_service != target
                or record.requested_replicas != approved_replicas
                or record.recommendation_fingerprint != approved_fingerprint
                or record.approved_fingerprint != approved_fingerprint
            ):
                return {
                    "incident_id": incident.id,
                    "status": "denied",
                    "reason": "Decision is unapproved, safety-rejected, or mismatched",
                }

            effective_ev_fp = evidence_fingerprint or record.evidence_fingerprint

            # Cross-incident cooldown & retry limits.
            attempt_count = db.scalar(
                select(func.count(RecoveryHistory.id)).where(RecoveryHistory.incident_id == incident.id)
            ) or 0
            last_target_attempt_at = db.scalar(
                select(RecoveryHistory)
                .join(IncidentRecord, RecoveryHistory.incident_id == IncidentRecord.id)
                .where(
                    IncidentRecord.affected_service == target,
                )
                .order_by(RecoveryHistory.started_at.desc())
                .limit(1)
            )
            last_attempt_at = last_target_attempt_at.started_at if last_target_attempt_at else None

            # Re-run deterministic safety validation immediately before execution.
            ev_dict = json.loads(record.evidence_json or "{}")
            ev_obj = OperationalEvidence(**ev_dict)
            rec_obj = RecoveryRecommendation(
                diagnosed_root_cause=record.diagnosed_root_cause,
                recommended_action=record.recommended_action,
                target_service=record.target_service,
                requested_replicas=record.requested_replicas,
                confidence=record.confidence,
                reasoning=record.reasoning,
                supporting_evidence=json.loads(record.supporting_evidence_json or "[]"),
                recommender_source=record.recommender_source,
                model_name=record.model_name,
                evidence_fingerprint=record.evidence_fingerprint,
            )
            safety = validate_recommendation(
                recommendation=rec_obj,
                evidence=ev_obj,
                attempt_count=attempt_count,
                last_attempt_at=last_attempt_at,
                config=self.policy_config,
                current_evidence_fingerprint=effective_ev_fp,
                incident_active=incident.status in {"open", "recovering"},
            )
            if not safety.approved_for_execution:
                return {
                    "incident_id": incident.id,
                    "status": "denied",
                    "reason": "; ".join(safety.reasons),
                }

            action = approved_action
            requested_replicas = approved_replicas
            if action == "scale_deployment":
                current_replicas = self.k8s_client.get_deployment_replicas(target)
                if current_replicas >= self.policy_config.max_replicas:
                    return {
                        "incident_id": incident.id,
                        "status": "denied",
                        "reason": f"Already at max_replicas ({current_replicas}/{self.policy_config.max_replicas})",
                    }
                if requested_replicas is None:
                    requested_replicas = current_replicas + 1

            decision = evaluate_policy(
                affected_service=target,
                action=action,
                attempt_count=attempt_count,
                last_attempt_at=last_attempt_at,
                requested_replicas=requested_replicas,
                config=self.policy_config,
            )
            if not decision.approved:
                if attempt_count >= self.policy_config.max_retries:
                    incident.status = "failed"
                    db.commit()
                return {
                    "incident_id": incident.id,
                    "status": "denied",
                    "reason": decision.reason,
                }

            # Atomically consume single-use authorization token (bound to tenant, incident, action, target, replicas, evidence).
            auth_ok, auth_reason, auth_id = consume_authorization_atomically(
                db=db,
                raw_token=authorization_token,
                incident_id=incident.id,
                action=action,
                target_service=target,
                requested_replicas=approved_replicas,
                evidence_fingerprint=effective_ev_fp,
                tenant_id=(incident.tenant_id or "default"),
            )
            if not auth_ok:
                return {
                    "incident_id": incident.id,
                    "status": "denied",
                    "reason": auth_reason,
                }

            # Acquire per-target lock (one action per target at a time).
            if not acquire_target_lock(db, target, incident.id, authorization_id=auth_id):
                return {
                    "incident_id": incident.id,
                    "status": "denied",
                    "reason": f"Target '{target}' already has an active recovery in progress",
                }
            lock_acquired = True
            locked_target = target

            incident.status = "recovering"
            history = RecoveryHistory(
                incident_id=incident.id,
                recovery_action=decision.action,
                attempt_number=attempt_count + 1,
                target_resource=f"deployment/{decision.target_deployment}",
                outcome="pending",
                started_at=datetime.now(timezone.utc),
            )
            db.add(history)
            db.commit()
            db.refresh(history)

            try:
                if decision.action == "restart_deployment":
                    target_res = self.k8s_client.restart_deployment(decision.target_deployment)
                elif decision.action == "restart_pod":
                    if decision.target_deployment == "background-job-worker":
                        hb_state = check_worker_heartbeats("background-job-worker")
                        try:
                            target_res = self.k8s_client.restart_pod(
                                decision.target_deployment,
                                stale_instances=hb_state.get("stale_workers") or [],
                                timeout_seconds=self.policy_config.timeout_seconds,
                            )
                            if isinstance(target_res, str) and target_res.startswith("pod/"):
                                remove_worker_heartbeat("background-job-worker", instance_id=target_res[4:])
                        except TypeError:
                            target_res = self.k8s_client.restart_pod(decision.target_deployment)
                    else:
                        target_res = self.k8s_client.restart_pod(decision.target_deployment)
                elif decision.action == "scale_deployment":
                    target_res = self.k8s_client.scale_deployment(
                        decision.target_deployment,
                        requested_replicas,
                    )
                else:
                    raise ValueError(f"Unsupported action {decision.action}")

                history.target_resource = target_res
                verified, verify_msg = self.verifier_fn(
                    decision.target_deployment,
                    self.k8s_client,
                    timeout_seconds=self.policy_config.timeout_seconds,
                )
                history.completed_at = datetime.now(timezone.utc)
                history.details = verify_msg

                if verified:
                    history.outcome = "success"
                    history.verification_status = "passed"
                    # Leave final incident resolution to Phase 5 application-level verification.
                    incident.status = "recovering"
                    record_circuit_breaker_outcome(db, target, success=True)
                else:
                    history.outcome = "failed"
                    history.verification_status = "failed"
                    incident.status = "open"
                    record_circuit_breaker_outcome(db, target, success=False, reason=verify_msg)

                db.commit()
                return {
                    "incident_id": incident.id,
                    "attempt": history.attempt_number,
                    "action": history.recovery_action,
                    "outcome": history.outcome,
                    "verification_status": history.verification_status,
                }

            except Exception as exc:
                history.completed_at = datetime.now(timezone.utc)
                history.outcome = "failed"
                history.verification_status = "failed"
                history.details = str(exc)[:1000]
                incident.status = "open"
                db.commit()
                record_circuit_breaker_outcome(db, target, success=False, reason=str(exc))
                logger.exception("Recovery execution failed for incident #%s", incident.id)
                return {
                    "incident_id": incident.id,
                    "attempt": history.attempt_number,
                    "action": history.recovery_action,
                    "outcome": "failed",
                    "error": str(exc),
                }
        finally:
            if lock_acquired and locked_target:
                try:
                    release_target_lock(db, locked_target, incident_id=incident_id)
                except Exception:
                    logger.warning("Failed releasing target lock for %s", locked_target, exc_info=True)
            db.close()

    def run_once(self, lease_seconds: int = 120) -> list[dict]:
        """Run one detection + Phase 5 autonomous triage/recovery cycle with atomic incident leases."""
        from backend.recovery_intelligence.service import run_autonomous_recovery

        self.detect_unhealthy_services()
        owner = os.getenv("HOSTNAME") or f"{socket.gethostname()}-{os.getpid()}"
        now = datetime.now(timezone.utc)
        stale_cutoff = now - timedelta(seconds=lease_seconds)

        db = self.session_factory()
        try:
            open_ids = db.scalars(
                select(IncidentRecord.id).where(
                    IncidentRecord.status.in_(["open", "recovering"])
                ).order_by(IncidentRecord.id)
            ).all()
        finally:
            db.close()

        outcomes: list[dict] = []
        for inc_id in open_ids:
            db = self.session_factory()
            claimed = False
            try:
                res = db.execute(
                    update(IncidentRecord)
                    .where(
                        IncidentRecord.id == inc_id,
                        IncidentRecord.status.in_(["open", "recovering"]),
                        (
                            IncidentRecord.processing_claim_owner.is_(None)
                            | (IncidentRecord.processing_claimed_at <= stale_cutoff)
                        ),
                    )
                    .values(processing_claim_owner=owner, processing_claimed_at=now)
                )
                db.commit()
                claimed = res.rowcount == 1
            finally:
                db.close()

            if not claimed:
                continue

            try:
                outcomes.append(
                    run_autonomous_recovery(
                        incident_id=inc_id,
                        session_factory=self.session_factory,
                        coordinator=self,
                        prometheus_url=self.prometheus_url,
                    )
                )
            finally:
                db_rel = self.session_factory()
                try:
                    db_rel.execute(
                        update(IncidentRecord)
                        .where(
                            IncidentRecord.id == inc_id,
                            IncidentRecord.processing_claim_owner == owner,
                        )
                        .values(processing_claim_owner=None, processing_claimed_at=None)
                    )
                    db_rel.commit()
                finally:
                    db_rel.close()

        return outcomes


def run_coordinator_loop() -> None:
    poll_seconds = float(os.getenv("RECOVERY_POLL_SECONDS", "15"))
    coordinator = RecoveryCoordinator(session_factory=_build_session_factory())
    logger.info("Recovery Coordinator started (namespace=%s)", coordinator.k8s_client.namespace)

    while True:
        try:
            coordinator.run_once()
        except Exception:
            logger.exception("Recovery Coordinator cycle failed")
        time.sleep(poll_seconds)


if __name__ == "__main__":
    run_coordinator_loop()

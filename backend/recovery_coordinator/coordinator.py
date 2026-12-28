import json
import logging
import os
import time
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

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
    select_recovery_action,
)
from backend.recovery_coordinator.verifier import SERVICE_HEALTH_URLS, verify_service_health

configure_logging("recovery-coordinator")
logger = logging.getLogger(__name__)


def _build_session_factory():
    database_url = os.environ["DATABASE_URL"]
    engine = create_engine(database_url, pool_pre_ping=True)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False)


class RecoveryCoordinator:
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

        # 1. Check Prometheus firing alerts if reachable.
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

        # 2. Direct health check probe across HTTP services.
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
    ) -> dict:
        db = self.session_factory()
        try:
            incident = db.get(IncidentRecord, incident_id)
            if incident is None or incident.status in {"resolved", "failed"}:
                return {"incident_id": incident_id, "status": "skipped"}

            # Evaluate cooldown and retry limits across recent incidents for this service
            # (survives coordinator restarts and prevents bypass via repeated incidents).
            window_cutoff = datetime.now(timezone.utc) - timedelta(
                seconds=max(self.policy_config.cooldown_seconds * max(self.policy_config.max_retries, 1), 300)
            )
            histories = db.scalars(
                select(RecoveryHistory)
                .join(IncidentRecord, RecoveryHistory.incident_id == IncidentRecord.id)
                .where(
                    IncidentRecord.affected_service == incident.affected_service,
                    RecoveryHistory.started_at >= window_cutoff,
                )
                .order_by(RecoveryHistory.started_at.desc())
            ).all()

            attempt_count = len(histories)
            last_attempt_at = histories[0].started_at if histories else None

            if approved_action is not None:
                if decision_id is None or not approved_fingerprint:
                    return {
                        "incident_id": incident.id,
                        "status": "denied",
                        "reason": "approved_action requires decision_id and approved_fingerprint",
                    }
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
                    or record.requested_replicas != approved_replicas
                    or record.recommendation_fingerprint != approved_fingerprint
                    or record.approved_fingerprint != approved_fingerprint
                ):
                    return {
                        "incident_id": incident.id,
                        "status": "denied",
                        "reason": "Decision is unapproved, safety-rejected, or mismatched",
                    }

                from backend.recovery_intelligence.evidence import OperationalEvidence
                from backend.recovery_intelligence.recommender import RecoveryRecommendation
                from backend.recovery_intelligence.safety import validate_recommendation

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
                    current_evidence_fingerprint=ev_obj.evidence_fingerprint(),
                    incident_active=incident.status in {"open", "recovering"},
                )
                if not safety.approved_for_execution:
                    return {
                        "incident_id": incident.id,
                        "status": "denied",
                        "reason": "; ".join(safety.reasons),
                    }

            action = approved_action if approved_action is not None else select_recovery_action(incident.failure_type)
            requested_replicas = None
            if action == "scale_deployment":
                current_replicas = self.k8s_client.get_deployment_replicas(incident.affected_service)
                if current_replicas >= self.policy_config.max_replicas:
                    return {
                        "incident_id": incident.id,
                        "status": "denied",
                        "reason": f"Already at max_replicas ({current_replicas}/{self.policy_config.max_replicas})",
                    }
                requested_replicas = approved_replicas if approved_replicas is not None else (current_replicas + 1)

            decision = evaluate_policy(
                affected_service=incident.affected_service,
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
                logger.info(
                    "Recovery skipped for incident #%s (%s): %s",
                    incident.id,
                    incident.affected_service,
                    decision.reason,
                )
                return {
                    "incident_id": incident.id,
                    "status": "denied",
                    "reason": decision.reason,
                }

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
                    incident.status = "resolved"
                    incident.resolved_at = history.completed_at
                else:
                    history.outcome = "failed"
                    history.verification_status = "failed"
                    if history.attempt_number >= self.policy_config.max_retries:
                        incident.status = "failed"
                    else:
                        incident.status = "open"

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
                if history.attempt_number >= self.policy_config.max_retries:
                    incident.status = "failed"
                else:
                    incident.status = "open"
                db.commit()
                logger.exception("Recovery execution failed for incident #%s", incident.id)
                return {
                    "incident_id": incident.id,
                    "attempt": history.attempt_number,
                    "action": history.recovery_action,
                    "outcome": "failed",
                    "error": str(exc),
                }
        finally:
            db.close()

    def run_once(self) -> list[dict]:
        self.detect_unhealthy_services()
        db = self.session_factory()
        try:
            open_ids = db.scalars(
                select(IncidentRecord.id).where(
                    IncidentRecord.status.in_(["open", "recovering"])
                ).order_by(IncidentRecord.id)
            ).all()
        finally:
            db.close()

        return [self.process_incident(inc_id) for inc_id in open_ids]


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

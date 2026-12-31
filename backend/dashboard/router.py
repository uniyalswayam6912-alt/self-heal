import json
import logging
import os
import statistics
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import jwt
from fastapi import APIRouter, Depends, Header, HTTPException, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from backend.observability.incidents import (
    AnomalyFinding,
    AutonomyPolicyRecord,
    EscalationAuditLog,
    EscalationRecord,
    IncidentRecord,
    RecoveryDecisionRecord,
    RecoveryHistory,
)
from backend.recovery_coordinator.coordinator import RecoveryCoordinator
from backend.recovery_coordinator.policies import PolicyConfig
from backend.recovery_intelligence.escalation import (
    acknowledge_escalation,
    assign_escalation,
    resolve_escalation,
    update_escalation_investigation,
)
from backend.recovery_intelligence.evidence import _collect_prometheus_metrics
from backend.recovery_intelligence.risk_policy import (
    ALWAYS_ESCALATE_FAULTS,
    RISK_POLICY_TABLE,
)
from backend.recovery_intelligence.service import (
    approve_decision,
    execute_approved_decision,
)

logger = logging.getLogger("api-gateway.dashboard")

router = APIRouter(prefix="/dashboard", tags=["dashboard"])

STATIC_HTML_PATH = Path(__file__).resolve().parent / "static" / "index.html"

SERVICE_PROBE_URLS = {
    "api-gateway": os.getenv("API_GATEWAY_URL", "http://127.0.0.1:8000").rstrip("/") + "/health/ready",
    "auth-service": os.getenv("AUTH_SERVICE_URL", "http://auth-service:8000").rstrip("/") + "/health/ready",
    "project-task-service": os.getenv("PROJECT_TASK_SERVICE_URL", "http://project-task-service:8000").rstrip("/") + "/health/ready",
    "background-job-service": os.getenv("BACKGROUND_JOB_SERVICE_URL", "http://background-job-service:8000").rstrip("/") + "/health/ready",
    "notification-service": os.getenv("NOTIFICATION_SERVICE_URL", "http://notification-service:8000").rstrip("/") + "/health/ready",
    "integration-service": os.getenv("INTEGRATION_SERVICE_URL", "http://integration-service:8000").rstrip("/") + "/health/ready",
}

# Server-enforced hard limits (dashboard can tighten, never exceed).
SERVER_MAX_RETRIES = 2
SERVER_MAX_REPLICAS = 5
SERVER_MIN_COOLDOWN_SECONDS = 30
SERVER_MAX_COOLDOWN_SECONDS = 3600

_SESSION_FACTORY = None


def _get_session_factory():
    global _SESSION_FACTORY
    if _SESSION_FACTORY is None:
        db_url = os.getenv("DATABASE_URL", "").strip()
        if not db_url:
            raise HTTPException(status_code=500, detail="DATABASE_URL is not configured")
        engine = create_engine(db_url, pool_pre_ping=True)
        _SESSION_FACTORY = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    return _SESSION_FACTORY


class DashboardUser(BaseModel):
    user_id: int
    email: str
    tenant_id: str


def get_dashboard_user(
    authorization: str | None = Header(default=None),
    x_tenant_id: str | None = Header(default=None, alias="X-Tenant-ID"),
) -> DashboardUser:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = authorization.split(" ", 1)[1].strip()
    secret = os.getenv("JWT_SECRET_KEY", "").strip()
    if not secret:
        raise HTTPException(status_code=500, detail="JWT_SECRET_KEY is not configured")
    try:
        payload = jwt.decode(
            token,
            secret,
            algorithms=["HS256"],
            options={"require": ["sub", "user_id", "tenant_id", "exp"]},
        )
        user_id = int(payload["user_id"])
        email = str(payload["sub"]).strip().lower()
        jwt_tenant = str(payload["tenant_id"] or "").strip()[:100]
    except (jwt.InvalidTokenError, TypeError, ValueError, KeyError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid, expired, or tenant-missing token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not jwt_tenant:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Verified tenant membership claim is required",
        )
    if x_tenant_id and x_tenant_id.strip()[:100] != jwt_tenant:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant header mismatch")

    # Fail closed: require an existing user with verified server-side tenant membership.
    from backend.auth_service.models import User

    db = None
    try:
        db = _get_session_factory()()
        db_user = db.get(User, user_id)
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Tenant membership verification unavailable",
        )
    finally:
        if db is not None:
            db.close()

    if db_user is None or not db_user.tenant_id or not db_user.tenant_id.strip():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Verified server-side tenant membership is required",
        )
    if db_user.tenant_id.strip()[:100] != jwt_tenant:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Tenant membership mismatch",
        )

    return DashboardUser(user_id=user_id, email=email, tenant_id=jwt_tenant)


class PolicyUpdateRequest(BaseModel):
    autonomy_enabled: bool = False
    enabled_pairs: list[str] = Field(default_factory=list)
    cooldown_seconds: int = Field(default=60)
    max_retries: int = Field(default=2)
    max_replicas: int = Field(default=5)
    kill_switch: bool = False


class DecisionActionRequest(BaseModel):
    fingerprint: str
    authorization_token: str | None = None


class EscalationAssignRequest(BaseModel):
    assignee: str = Field(min_length=1, max_length=120)


class EscalationInvestigateRequest(BaseModel):
    status: str = Field(default="investigating")
    note: str = Field(default="", max_length=500)


class EscalationResolveRequest(BaseModel):
    note: str = Field(default="", max_length=500)


class EscalationRemediateRequest(BaseModel):
    decision_id: int
    fingerprint: str
    authorization_token: str


class LabTriggerRequest(BaseModel):
    scenario: str = Field(default="worker_crash")
    duration_seconds: int = Field(default=20, ge=5, le=120)
    auto_recover: bool = Field(default=True)


@router.get("", response_class=HTMLResponse)
def serve_dashboard():
    if not STATIC_HTML_PATH.exists():
        raise HTTPException(status_code=404, detail="Dashboard UI not found")
    return HTMLResponse(content=STATIC_HTML_PATH.read_text(encoding="utf-8"))


@router.get("/api/public-health")
def get_public_health():
    """Aggregate platform status for the unauthenticated login screen (no secrets or tenant data)."""
    ready = 0
    total = len(SERVICE_PROBE_URLS)
    with httpx.Client(timeout=1.5) as client:
        for svc, url in SERVICE_PROBE_URLS.items():
            if svc == "api-gateway":
                ready += 1
                continue
            try:
                r = client.get(url)
                if r.status_code == 200:
                    ready += 1
            except Exception:
                pass
    if ready == total:
        agg = "online"
    elif ready > 0:
        agg = "degraded"
    else:
        agg = "offline"
    return {"status": agg, "ready_count": ready, "total_count": total}


_PROM_RANGES = {
    "15m": (900, "30s"),
    "1h": (3600, "60s"),
    "6h": (21600, "300s"),
    "24h": (86400, "900s"),
}


@router.get("/api/monitoring")
def get_monitoring(
    range: str = "1h",
    user: DashboardUser = Depends(get_dashboard_user),
):
    """Historical Prometheus time-series and active alerts (real data only)."""
    window_sec, step = _PROM_RANGES.get(range, _PROM_RANGES["1h"])
    range_key = range if range in _PROM_RANGES else "1h"
    prom_url = os.getenv("PROMETHEUS_URL", "http://prometheus:9090").rstrip("/")
    end_ts = int(datetime.now(timezone.utc).timestamp())
    start_ts = end_ts - window_sec

    queries = {
        "cpu_percent": "selfheal_process_cpu_percent",
        "memory_rss_mb": "selfheal_process_memory_rss_bytes / (1024 * 1024)",
        "p50_latency_ms": 'histogram_quantile(0.50, sum by (le, service) (rate(http_request_duration_seconds_bucket[5m]))) * 1000',
        "p95_latency_ms": 'histogram_quantile(0.95, sum by (le, service) (rate(http_request_duration_seconds_bucket[5m]))) * 1000',
        "error_rate_pct": '(sum by (service) (rate(http_errors_total[5m])) / clamp_min(sum by (service) (rate(http_requests_total[5m])), 1e-9)) * 100',
        "kafka_lag": "sum by (service) (kafka_consumer_lag)",
        "job_failures_rate": 'sum by (job_type) (rate(background_jobs_total{status="failed"}[5m]))',
        "job_throughput_rate": 'sum by (job_type) (rate(background_jobs_total{status="completed"}[5m]))',
    }

    series: dict[str, list[dict[str, Any]]] = {k: [] for k in queries}
    alerts: list[dict[str, Any]] = []
    prom_ok = False

    with httpx.Client(timeout=3.0) as client:
        for key, expr in queries.items():
            try:
                r = client.get(
                    f"{prom_url}/api/v1/query_range",
                    params={"query": expr, "start": start_ts, "end": end_ts, "step": step},
                )
                if r.status_code == 200:
                    prom_ok = True
                    results = r.json().get("data", {}).get("result", [])
                    for item in results:
                        metric = item.get("metric", {})
                        label = metric.get("service") or metric.get("job_type") or metric.get("job") or "all"
                        pts = []
                        for ts, val in item.get("values", []):
                            try:
                                fv = float(val)
                                if fv == fv:  # filter NaN
                                    pts.append([float(ts), round(fv, 4)])
                            except (TypeError, ValueError):
                                continue
                        if pts:
                            series[key].append({"label": str(label), "points": pts})
            except Exception:
                pass

        try:
            ar = client.get(f"{prom_url}/api/v1/alerts")
            if ar.status_code == 200:
                prom_ok = True
                for a in ar.json().get("data", {}).get("alerts", []):
                    alerts.append({
                        "name": a.get("labels", {}).get("alertname", "Alert"),
                        "severity": a.get("labels", {}).get("severity", "warning"),
                        "state": a.get("state", "firing"),
                        "service": a.get("labels", {}).get("service") or a.get("labels", {}).get("job") or "",
                        "summary": a.get("annotations", {}).get("summary", ""),
                        "active_at": a.get("activeAt"),
                    })
        except Exception:
            pass

    return {
        "range": range_key,
        "step": step,
        "prometheus_available": prom_ok,
        "series": series,
        "alerts": alerts,
    }


@router.get("/api/overview")
def get_overview(user: DashboardUser = Depends(get_dashboard_user)):
    prom_url = os.getenv("PROMETHEUS_URL", "http://prometheus:9090").rstrip("/")
    services: list[dict[str, Any]] = []

    with httpx.Client(timeout=2.5) as client:
        for svc, url in SERVICE_PROBE_URLS.items():
            health_status = "unreachable"
            deps: dict[str, Any] = {}
            try:
                if svc == "api-gateway":
                    health_status = "ready"
                else:
                    r = client.get(url)
                    data = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
                    health_status = data.get("status", "ready" if r.status_code == 200 else "not_ready")
                    deps = data.get("dependencies", {})
            except Exception:
                health_status = "unreachable"

            metrics = _collect_prometheus_metrics(svc, prom_url)
            services.append({
                "service": svc,
                "status": health_status,
                "dependencies": deps,
                "metrics": metrics,
            })

    sf = _get_session_factory()
    db = sf()
    try:
        incidents = db.scalars(
            select(IncidentRecord).where(IncidentRecord.tenant_id == user.tenant_id)
        ).all()
        histories = db.scalars(
            select(RecoveryHistory)
            .join(IncidentRecord, RecoveryHistory.incident_id == IncidentRecord.id)
            .where(IncidentRecord.tenant_id == user.tenant_id)
        ).all()
        anomalies = db.scalars(
            select(AnomalyFinding).where(AnomalyFinding.tenant_id == user.tenant_id)
        ).all()
        escalations = db.scalars(
            select(EscalationRecord).where(EscalationRecord.tenant_id == user.tenant_id)
        ).all()

        total_inc = len(incidents)
        active_inc = sum(1 for i in incidents if i.status in {"open", "recovering"})
        resolved_inc = sum(1 for i in incidents if i.status == "resolved")
        failed_inc = sum(1 for i in incidents if i.status == "failed")

        completed_hist = [h for h in histories if h.outcome in {"success", "failed"}]
        success_hist = [h for h in completed_hist if h.outcome == "success"]
        success_rate = round(len(success_hist) / len(completed_hist), 4) if completed_hist else None

        recovery_durations = [
            (h.completed_at - h.started_at).total_seconds()
            for h in histories
            if h.completed_at and h.started_at
        ]
        avg_recovery_sec = round(sum(recovery_durations) / len(recovery_durations), 3) if recovery_durations else None

        det_latencies = [a.detection_latency_ms for a in anomalies if a.detection_latency_ms is not None]
        median_detection_ms = round(statistics.median(det_latencies), 3) if det_latencies else None

        return {
            "tenant_id": user.tenant_id,
            "services": services,
            "stats": {
                "total_incidents": total_inc,
                "active_incidents": active_inc,
                "resolved_incidents": resolved_inc,
                "failed_incidents": failed_inc,
                "open_escalations": sum(1 for e in escalations if e.status in {"open", "acknowledged"}),
                "total_recovery_attempts": len(histories),
                "recovery_success_rate": success_rate,
                "avg_recovery_seconds": avg_recovery_sec,
                "median_detection_ms": median_detection_ms,
                "anomaly_findings_count": len(anomalies),
            },
        }
    finally:
        db.close()


@router.get("/api/incidents")
def list_incidents(user: DashboardUser = Depends(get_dashboard_user)):
    sf = _get_session_factory()
    db = sf()
    try:
        incidents = db.scalars(
            select(IncidentRecord)
            .where(IncidentRecord.tenant_id == user.tenant_id)
            .order_by(IncidentRecord.id.desc())
            .limit(50)
        ).all()
        out = []
        for inc in incidents:
            hists = db.scalars(
                select(RecoveryHistory)
                .where(RecoveryHistory.incident_id == inc.id)
                .order_by(RecoveryHistory.id.desc())
            ).all()
            anoms = db.scalars(
                select(AnomalyFinding)
                .where(AnomalyFinding.incident_id == inc.id)
                .order_by(AnomalyFinding.id.desc())
            ).all()
            out.append({
                "id": inc.id,
                "affected_service": inc.affected_service,
                "failure_type": inc.failure_type,
                "severity": inc.severity,
                "status": inc.status,
                "description": inc.description,
                "detected_at": inc.detected_at,
                "resolved_at": inc.resolved_at,
                "recovery_history": [
                    {
                        "id": h.id,
                        "action": h.recovery_action,
                        "attempt": h.attempt_number,
                        "target": h.target_resource,
                        "outcome": h.outcome,
                        "verification_status": h.verification_status,
                        "details": h.details,
                        "started_at": h.started_at,
                        "completed_at": h.completed_at,
                    }
                    for h in hists
                ],
                "anomalies": [
                    {
                        "id": a.id,
                        "detector": a.detector_source,
                        "score": a.anomaly_score,
                        "type": a.anomaly_type,
                        "detection_latency_ms": a.detection_latency_ms,
                    }
                    for a in anoms
                ],
            })
        return {"incidents": out}
    finally:
        db.close()


@router.get("/api/decisions")
def list_decisions(user: DashboardUser = Depends(get_dashboard_user)):
    sf = _get_session_factory()
    db = sf()
    try:
        rows = db.scalars(
            select(RecoveryDecisionRecord)
            .where(RecoveryDecisionRecord.tenant_id == user.tenant_id)
            .order_by(RecoveryDecisionRecord.id.desc())
            .limit(50)
        ).all()
        return {
            "decisions": [
                {
                    "id": r.id,
                    "incident_id": r.incident_id,
                    "recovery_history_id": r.recovery_history_id,
                    "target_service": r.target_service,
                    "recommender_source": r.recommender_source,
                    "model_name": r.model_name,
                    "diagnosed_root_cause": r.diagnosed_root_cause,
                    "recommended_action": r.recommended_action,
                    "requested_replicas": r.requested_replicas,
                    "confidence": r.confidence,
                    "reasoning": r.reasoning,
                    "supporting_evidence": json.loads(r.supporting_evidence_json or "[]"),
                    "evidence": json.loads(r.evidence_json or "{}"),
                    "recommendation_fingerprint": r.recommendation_fingerprint,
                    "safety_approved": r.safety_approved,
                    "safety_reasons": json.loads(r.safety_reasons_json or "[]"),
                    "risks": json.loads(r.risks_json or "[]"),
                    "approval_status": r.approval_status,
                    "approved_by": r.approved_by,
                    "execution_status": r.execution_status,
                    "app_verification_status": r.app_verification_status,
                    "app_verification": json.loads(r.app_verification_json or "null"),
                    "outcome_verified": r.outcome_verified,
                    "created_at": r.created_at,
                }
                for r in rows
            ]
        }
    finally:
        db.close()


@router.post("/api/decisions/{decision_id}/approve")
def approve_dashboard_decision(
    decision_id: int,
    body: DecisionActionRequest,
    user: DashboardUser = Depends(get_dashboard_user),
):
    sf = _get_session_factory()
    db = sf()
    try:
        rec = db.get(RecoveryDecisionRecord, decision_id)
        if rec is None:
            raise HTTPException(status_code=404, detail="Decision not found")
        if rec.tenant_id != user.tenant_id:
            raise HTTPException(status_code=403, detail="Cross-tenant access denied")
    finally:
        db.close()

    try:
        updated, raw_token = approve_decision(
            decision_id=decision_id,
            approved_by=user.email,
            expected_fingerprint=body.fingerprint,
            session_factory=sf,
        )
        logger.info("Dashboard decision #%s approved by %s (tenant=%s)", decision_id, user.email, user.tenant_id)
        return {
            "decision_id": updated.id,
            "approval_status": updated.approval_status,
            "approved_by": updated.approved_by,
            "authorization_token": raw_token,
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/api/decisions/{decision_id}/reject")
def reject_dashboard_decision(
    decision_id: int,
    user: DashboardUser = Depends(get_dashboard_user),
):
    sf = _get_session_factory()
    db = sf()
    try:
        rec = db.get(RecoveryDecisionRecord, decision_id)
        if rec is None:
            raise HTTPException(status_code=404, detail="Decision not found")
        if rec.tenant_id != user.tenant_id:
            raise HTTPException(status_code=403, detail="Cross-tenant access denied")
        if rec.execution_status != "not_executed":
            raise HTTPException(status_code=400, detail="Decision already processed")
        rec.approval_status = "rejected"
        rec.approved_by = f"human:{user.email}"
        rec.approved_at = datetime.now(timezone.utc)
        db.commit()
        logger.info("Dashboard decision #%s rejected by %s (tenant=%s)", decision_id, user.email, user.tenant_id)
        return {"decision_id": rec.id, "approval_status": rec.approval_status}
    finally:
        db.close()


@router.post("/api/decisions/{decision_id}/execute")
def execute_dashboard_decision(
    decision_id: int,
    body: DecisionActionRequest,
    user: DashboardUser = Depends(get_dashboard_user),
):
    sf = _get_session_factory()
    db = sf()
    policy_cfg = PolicyConfig()
    try:
        rec = db.get(RecoveryDecisionRecord, decision_id)
        if rec is None:
            raise HTTPException(status_code=404, detail="Decision not found")
        if rec.tenant_id != user.tenant_id:
            raise HTTPException(status_code=403, detail="Cross-tenant access denied")
        pol = db.scalar(select(AutonomyPolicyRecord).where(AutonomyPolicyRecord.tenant_id == user.tenant_id))
        if pol is not None:
            if pol.kill_switch:
                raise HTTPException(status_code=409, detail="Recovery kill switch is active for tenant")
            policy_cfg = PolicyConfig(
                cooldown_seconds=max(SERVER_MIN_COOLDOWN_SECONDS, min(pol.cooldown_seconds, SERVER_MAX_COOLDOWN_SECONDS)),
                max_retries=max(1, min(pol.max_retries, SERVER_MAX_RETRIES)),
                max_replicas=max(1, min(pol.max_replicas, SERVER_MAX_REPLICAS)),
            )
    finally:
        db.close()

    coord = RecoveryCoordinator(session_factory=sf, policy_config=policy_cfg)
    res = execute_approved_decision(
        decision_id=decision_id,
        session_factory=sf,
        coordinator=coord,
        authorization_token=body.authorization_token,
    )
    logger.info("Dashboard execution triggered for decision #%s by %s: %s", decision_id, user.email, res.get("status") or res.get("coordinator_result"))
    return res


@router.get("/api/escalations")
def list_dashboard_escalations(user: DashboardUser = Depends(get_dashboard_user)):
    sf = _get_session_factory()
    db = sf()
    try:
        rows = db.scalars(
            select(EscalationRecord)
            .where(EscalationRecord.tenant_id == user.tenant_id)
            .order_by(EscalationRecord.id.desc())
            .limit(50)
        ).all()
        out = []
        for e in rows:
            audits = db.scalars(
                select(EscalationAuditLog)
                .where(
                    EscalationAuditLog.escalation_id == e.id,
                    EscalationAuditLog.tenant_id == user.tenant_id,
                )
                .order_by(EscalationAuditLog.id.asc())
            ).all()
            out.append({
                "id": e.id,
                "incident_id": e.incident_id,
                "decision_id": e.decision_id,
                "severity": e.severity,
                "team": e.team,
                "target_service": e.target_service,
                "status": e.status,
                "assigned_to": e.assigned_to,
                "acknowledged_by": e.acknowledged_by,
                "acknowledged_at": e.acknowledged_at,
                "resolved_by": e.resolved_by,
                "resolved_at": e.resolved_at,
                "human_verification_status": e.human_verification_status,
                "notification_status": e.notification_status,
                "notification_reference": e.notification_reference,
                "notification_retry_count": e.notification_retry_count,
                "summary": json.loads(e.summary_json or "{}"),
                "created_at": e.created_at,
                "updated_at": e.updated_at,
                "audit_logs": [
                    {
                        "id": a.id,
                        "event_type": a.event_type,
                        "actor": a.actor,
                        "details": a.details,
                        "created_at": a.created_at,
                    }
                    for a in audits
                ],
            })
        return {"escalations": out}
    finally:
        db.close()


@router.get("/api/escalations/{escalation_id}")
def get_dashboard_escalation_detail(escalation_id: int, user: DashboardUser = Depends(get_dashboard_user)):
    sf = _get_session_factory()
    db = sf()
    try:
        e = db.get(EscalationRecord, escalation_id)
        if e is None:
            raise HTTPException(status_code=404, detail="Escalation not found")
        if e.tenant_id != user.tenant_id:
            raise HTTPException(status_code=403, detail="Cross-tenant access denied")
        inc = db.get(IncidentRecord, e.incident_id)
        decs = db.scalars(
            select(RecoveryDecisionRecord)
            .where(
                RecoveryDecisionRecord.incident_id == e.incident_id,
                RecoveryDecisionRecord.tenant_id == user.tenant_id,
            )
            .order_by(RecoveryDecisionRecord.id.desc())
        ).all()
        hists = db.scalars(
            select(RecoveryHistory)
            .where(RecoveryHistory.incident_id == e.incident_id)
            .order_by(RecoveryHistory.id.desc())
        ).all()
        audits = db.scalars(
            select(EscalationAuditLog)
            .where(
                EscalationAuditLog.escalation_id == e.id,
                EscalationAuditLog.tenant_id == user.tenant_id,
            )
            .order_by(EscalationAuditLog.id.asc())
        ).all()
        return {
            "escalation": {
                "id": e.id,
                "incident_id": e.incident_id,
                "decision_id": e.decision_id,
                "severity": e.severity,
                "team": e.team,
                "target_service": e.target_service,
                "status": e.status,
                "assigned_to": e.assigned_to,
                "acknowledged_by": e.acknowledged_by,
                "acknowledged_at": e.acknowledged_at,
                "resolved_by": e.resolved_by,
                "resolved_at": e.resolved_at,
                "human_verification_status": e.human_verification_status,
                "notification_status": e.notification_status,
                "notification_reference": e.notification_reference,
                "notification_retry_count": e.notification_retry_count,
                "summary": json.loads(e.summary_json or "{}"),
                "created_at": e.created_at,
                "updated_at": e.updated_at,
            },
            "incident": {
                "id": inc.id,
                "affected_service": inc.affected_service,
                "failure_type": inc.failure_type,
                "severity": inc.severity,
                "status": inc.status,
                "description": inc.description,
                "detected_at": inc.detected_at,
                "resolved_at": inc.resolved_at,
            } if inc else None,
            "decisions": [
                {
                    "id": d.id,
                    "recovery_history_id": d.recovery_history_id,
                    "recommender_source": d.recommender_source,
                    "model_name": d.model_name,
                    "diagnosed_root_cause": d.diagnosed_root_cause,
                    "recommended_action": d.recommended_action,
                    "confidence": d.confidence,
                    "reasoning": d.reasoning,
                    "recommendation_fingerprint": d.recommendation_fingerprint,
                    "safety_approved": d.safety_approved,
                    "safety_reasons": json.loads(d.safety_reasons_json or "[]"),
                    "approval_status": d.approval_status,
                    "approved_by": d.approved_by,
                    "execution_status": d.execution_status,
                    "app_verification_status": d.app_verification_status,
                    "outcome_verified": d.outcome_verified,
                    "created_at": d.created_at,
                }
                for d in decs
            ],
            "recovery_history": [
                {
                    "id": h.id,
                    "action": h.recovery_action,
                    "attempt": h.attempt_number,
                    "target": h.target_resource,
                    "outcome": h.outcome,
                    "verification_status": h.verification_status,
                    "details": h.details,
                    "started_at": h.started_at,
                    "completed_at": h.completed_at,
                }
                for h in hists
            ],
            "audit_logs": [
                {
                    "id": a.id,
                    "event_type": a.event_type,
                    "actor": a.actor,
                    "details": a.details,
                    "created_at": a.created_at,
                }
                for a in audits
            ],
        }
    finally:
        db.close()


@router.post("/api/escalations/{escalation_id}/investigate")
def investigate_dashboard_escalation(
    escalation_id: int,
    body: EscalationInvestigateRequest,
    user: DashboardUser = Depends(get_dashboard_user),
):
    try:
        esc = update_escalation_investigation(
            escalation_id, user.tenant_id, body.status, user.email, _get_session_factory(), note=body.note
        )
        return {"id": esc.id, "status": esc.status}
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        status_code = 404 if "not found" in str(exc).lower() else 400
        raise HTTPException(status_code=status_code, detail=str(exc))


@router.post("/api/escalations/{escalation_id}/remediate")
def remediate_dashboard_escalation(
    escalation_id: int,
    body: EscalationRemediateRequest,
    user: DashboardUser = Depends(get_dashboard_user),
):
    sf = _get_session_factory()
    db = sf()
    try:
        esc = db.get(EscalationRecord, escalation_id)
        if esc is None:
            raise HTTPException(status_code=404, detail="Escalation not found")
        if esc.tenant_id != user.tenant_id:
            raise HTTPException(status_code=403, detail="Cross-tenant access denied")
        dec = db.get(RecoveryDecisionRecord, body.decision_id)
        if dec is None or dec.incident_id != esc.incident_id or dec.tenant_id != user.tenant_id:
            raise HTTPException(status_code=404, detail="Decision not found for this escalation")
        if not dec.safety_approved:
            raise HTTPException(status_code=403, detail="Safety-rejected decision cannot be executed")
        if dec.approval_status != "approved" or dec.approved_fingerprint != body.fingerprint:
            raise HTTPException(status_code=403, detail="Explicit valid human authorization is required")
        pol = db.scalar(select(AutonomyPolicyRecord).where(AutonomyPolicyRecord.tenant_id == user.tenant_id))
        policy_cfg = PolicyConfig() if pol is None else PolicyConfig(
            cooldown_seconds=max(SERVER_MIN_COOLDOWN_SECONDS, min(pol.cooldown_seconds, SERVER_MAX_COOLDOWN_SECONDS)),
            max_retries=max(1, min(pol.max_retries, SERVER_MAX_RETRIES)),
            max_replicas=max(1, min(pol.max_replicas, SERVER_MAX_REPLICAS)),
        )
    finally:
        db.close()

    coord = RecoveryCoordinator(session_factory=sf, policy_config=policy_cfg)
    res = execute_approved_decision(
        decision_id=body.decision_id,
        session_factory=sf,
        coordinator=coord,
        authorization_token=body.authorization_token,
    )

    db = sf()
    try:
        db.add(
            EscalationAuditLog(
                escalation_id=escalation_id,
                tenant_id=user.tenant_id,
                event_type="remediation_executed",
                actor=user.email,
                details=f"decision=#{body.decision_id} status={res.get('status')} verify={res.get('verification_status') or (res.get('app_verification') or {}).get('status')}",
            )
        )
        db.commit()
    finally:
        db.close()
    return res


@router.post("/api/escalations/{escalation_id}/acknowledge")
def ack_dashboard_escalation(escalation_id: int, user: DashboardUser = Depends(get_dashboard_user)):
    try:
        esc = acknowledge_escalation(escalation_id, user.tenant_id, user.email, _get_session_factory())
        return {"id": esc.id, "status": esc.status, "acknowledged_by": esc.acknowledged_by}
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.post("/api/escalations/{escalation_id}/assign")
def assign_dashboard_escalation(
    escalation_id: int,
    body: EscalationAssignRequest,
    user: DashboardUser = Depends(get_dashboard_user),
):
    try:
        esc = assign_escalation(escalation_id, user.tenant_id, body.assignee, user.email, _get_session_factory())
        return {"id": esc.id, "assigned_to": esc.assigned_to}
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.post("/api/escalations/{escalation_id}/resolve")
def resolve_dashboard_escalation(
    escalation_id: int,
    body: EscalationResolveRequest | None = None,
    user: DashboardUser = Depends(get_dashboard_user),
):
    sf = _get_session_factory()
    db = sf()
    verified_status = None
    try:
        esc_row = db.get(EscalationRecord, escalation_id)
        if esc_row is None:
            raise HTTPException(status_code=404, detail="Escalation not found")
        if esc_row.tenant_id != user.tenant_id:
            raise HTTPException(status_code=403, detail="Cross-tenant access denied")
        inc = db.get(IncidentRecord, esc_row.incident_id)
        verified_dec = db.scalar(
            select(RecoveryDecisionRecord)
            .where(
                RecoveryDecisionRecord.incident_id == esc_row.incident_id,
                RecoveryDecisionRecord.outcome_verified.is_(True),
            )
            .order_by(RecoveryDecisionRecord.id.desc())
        )
        if (inc is None or inc.status != "resolved") and verified_dec is None:
            raise HTTPException(
                status_code=409,
                detail="Cannot resolve escalation before application-level recovery is verified",
            )
        verified_status = "passed"
    finally:
        db.close()

    try:
        esc = resolve_escalation(
            escalation_id,
            user.tenant_id,
            user.email,
            sf,
            resolution_note=(body.note if body else ""),
            verified_status=verified_status,
        )
        return {"id": esc.id, "status": esc.status, "resolved_by": esc.resolved_by, "human_verification_status": esc.human_verification_status}
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.get("/api/policies")
def get_dashboard_policies(user: DashboardUser = Depends(get_dashboard_user)):
    sf = _get_session_factory()
    db = sf()
    try:
        row = db.scalar(select(AutonomyPolicyRecord).where(AutonomyPolicyRecord.tenant_id == user.tenant_id))
        if row is None:
            return {
                "tenant_id": user.tenant_id,
                "autonomy_enabled": False,
                "enabled_pairs": [],
                "cooldown_seconds": 60,
                "max_retries": 2,
                "max_replicas": 5,
                "kill_switch": False,
                "server_limits": {
                    "min_cooldown_seconds": SERVER_MIN_COOLDOWN_SECONDS,
                    "max_cooldown_seconds": SERVER_MAX_COOLDOWN_SECONDS,
                    "max_retries": SERVER_MAX_RETRIES,
                    "max_replicas": SERVER_MAX_REPLICAS,
                },
            }
        return {
            "tenant_id": row.tenant_id,
            "autonomy_enabled": row.autonomy_enabled,
            "enabled_pairs": json.loads(row.enabled_pairs_json or "[]"),
            "cooldown_seconds": row.cooldown_seconds,
            "max_retries": row.max_retries,
            "max_replicas": row.max_replicas,
            "kill_switch": row.kill_switch,
            "updated_by": row.updated_by,
            "server_limits": {
                "min_cooldown_seconds": SERVER_MIN_COOLDOWN_SECONDS,
                "max_cooldown_seconds": SERVER_MAX_COOLDOWN_SECONDS,
                "max_retries": SERVER_MAX_RETRIES,
                "max_replicas": SERVER_MAX_REPLICAS,
            },
        }
    finally:
        db.close()


@router.put("/api/policies")
def update_dashboard_policies(
    body: PolicyUpdateRequest,
    user: DashboardUser = Depends(get_dashboard_user),
):
    # Server-enforced bounds: dashboard can tighten, never exceed backend maximums.
    if body.cooldown_seconds < SERVER_MIN_COOLDOWN_SECONDS or body.cooldown_seconds > SERVER_MAX_COOLDOWN_SECONDS:
        raise HTTPException(
            status_code=400,
            detail=f"cooldown_seconds must be between {SERVER_MIN_COOLDOWN_SECONDS} and {SERVER_MAX_COOLDOWN_SECONDS}",
        )
    if body.max_retries < 1 or body.max_retries > SERVER_MAX_RETRIES:
        raise HTTPException(status_code=400, detail=f"max_retries must be between 1 and {SERVER_MAX_RETRIES}")
    if body.max_replicas < 1 or body.max_replicas > SERVER_MAX_REPLICAS:
        raise HTTPException(status_code=400, detail=f"max_replicas must be between 1 and {SERVER_MAX_REPLICAS}")

    for pair in body.enabled_pairs:
        parts = [p.strip() for p in pair.split(":")]
        if len(parts) != 3:
            raise HTTPException(status_code=400, detail=f"Invalid pair format '{pair}'; expected fault:action:target")
        fault, action, target = parts
        if fault in ALWAYS_ESCALATE_FAULTS or (fault, action, target) not in RISK_POLICY_TABLE:
            raise HTTPException(status_code=400, detail=f"Pair '{pair}' is not permitted by the server risk policy")

    sf = _get_session_factory()
    db = sf()
    try:
        row = db.scalar(select(AutonomyPolicyRecord).where(AutonomyPolicyRecord.tenant_id == user.tenant_id))
        if row is None:
            row = AutonomyPolicyRecord(tenant_id=user.tenant_id)
            db.add(row)
        row.autonomy_enabled = body.autonomy_enabled
        row.enabled_pairs_json = json.dumps(body.enabled_pairs)
        row.cooldown_seconds = body.cooldown_seconds
        row.max_retries = body.max_retries
        row.max_replicas = body.max_replicas
        row.kill_switch = body.kill_switch
        row.updated_by = user.email
        db.commit()
        db.refresh(row)
        logger.info(
            "Dashboard autonomy policy updated by %s (tenant=%s enabled=%s kill_switch=%s max_retries=%s max_replicas=%s)",
            user.email,
            user.tenant_id,
            row.autonomy_enabled,
            row.kill_switch,
            row.max_retries,
            row.max_replicas,
        )
        return {
            "tenant_id": row.tenant_id,
            "autonomy_enabled": row.autonomy_enabled,
            "enabled_pairs": json.loads(row.enabled_pairs_json),
            "cooldown_seconds": row.cooldown_seconds,
            "max_retries": row.max_retries,
            "max_replicas": row.max_replicas,
            "kill_switch": row.kill_switch,
            "updated_by": row.updated_by,
        }
    finally:
        db.close()


@router.get("/api/history")
def list_recovery_history(user: DashboardUser = Depends(get_dashboard_user)):
    sf = _get_session_factory()
    db = sf()
    try:
        rows = db.execute(
            select(RecoveryHistory, IncidentRecord)
            .join(IncidentRecord, RecoveryHistory.incident_id == IncidentRecord.id)
            .where(IncidentRecord.tenant_id == user.tenant_id)
            .order_by(RecoveryHistory.id.desc())
            .limit(100)
        ).all()
        return {
            "history": [
                {
                    "id": h.id,
                    "incident_id": h.incident_id,
                    "affected_service": inc.affected_service,
                    "failure_type": inc.failure_type,
                    "incident_status": inc.status,
                    "action": h.recovery_action,
                    "attempt": h.attempt_number,
                    "target": h.target_resource,
                    "outcome": h.outcome,
                    "verification_status": h.verification_status,
                    "details": h.details,
                    "started_at": h.started_at,
                    "completed_at": h.completed_at,
                }
                for h, inc in rows
            ]
        }
    finally:
        db.close()


_LAB_SCENARIOS = {
    "worker_crash": ("background-job-worker", "crash", "worker_or_process_crash"),
    "api_gateway_http_500": ("api-gateway", "http_500", "service_unhealthy"),
    "api_gateway_latency": ("api-gateway", "latency", "high_latency"),
    "kafka_lag": ("kafka", "interrupt_consumption", "kafka_consumer_backlog"),
    "postgres_failure": ("postgres", "connection_failure", "database_saturation"),
    "integration_rate_limit": ("integration-service", "http_429", "external_api_degradation"),
}


@router.get("/api/lab/status")
def get_lab_status(user: DashboardUser = Depends(get_dashboard_user)):
    from backend.failure_simulator.simulator import is_simulation_allowed, list_active_simulations
    from backend.observability.health import check_worker_heartbeats

    return {
        "tenant_id": user.tenant_id,
        "simulation_allowed": is_simulation_allowed(),
        "app_env": os.getenv("APP_ENV", "development"),
        "scenarios": list(_LAB_SCENARIOS.keys()),
        "active_simulations": list_active_simulations(),
        "worker_heartbeats": check_worker_heartbeats("background-job-worker"),
    }


@router.post("/api/lab/trigger")
def trigger_lab_scenario(
    body: LabTriggerRequest,
    user: DashboardUser = Depends(get_dashboard_user),
):
    from backend.failure_simulator.simulator import assert_simulation_allowed, start_simulation
    from backend.observability.health import check_worker_heartbeats, expire_worker_heartbeat
    from backend.recovery_intelligence.service import recommend_for_incident, run_autonomous_recovery

    try:
        assert_simulation_allowed()
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))

    if body.scenario not in _LAB_SCENARIOS:
        raise HTTPException(status_code=400, detail=f"Unsupported scenario '{body.scenario}'")

    target_service, sim_failure_type, incident_failure_type = _LAB_SCENARIOS[body.scenario]
    sf = _get_session_factory()

    sim_params: dict[str, Any] = {"triggered_by": user.email, "tenant_id": user.tenant_id}
    if body.scenario == "worker_crash":
        hb_now = check_worker_heartbeats("background-job-worker")
        healthy = hb_now.get("healthy_workers") or []
        if healthy:
            sim_params["target_pod"] = healthy[0]

    # 1. Introduce controlled failure and record tenant-owned incident.
    sim_state = start_simulation(
        target_service=target_service,
        failure_type=sim_failure_type,
        duration_seconds=body.duration_seconds,
        params=sim_params,
        session_factory=sf,
    )
    if body.scenario == "worker_crash" and sim_params.get("target_pod"):
        expire_worker_heartbeat("background-job-worker", instance_id=sim_params["target_pod"])

    inc_id = sim_state.get("incident_id")
    if inc_id is not None:
        db = sf()
        try:
            inc = db.get(IncidentRecord, inc_id)
            if inc is not None:
                inc.tenant_id = user.tenant_id
                inc.failure_type = incident_failure_type
                db.commit()
        finally:
            db.close()

    logger.warning(
        "Recovery Lab triggered by %s (tenant=%s scenario=%s incident_id=%s)",
        user.email,
        user.tenant_id,
        body.scenario,
        inc_id,
    )

    # 2. Run Self-Heal intelligence & safety pipeline (real telemetry only, never bypassing policies).
    coord = RecoveryCoordinator(session_factory=sf)
    if body.auto_recover and inc_id is not None:
        outcome = run_autonomous_recovery(
            incident_id=inc_id,
            session_factory=sf,
            coordinator=coord,
        )
    elif inc_id is not None:
        dec = recommend_for_incident(
            incident_id=inc_id,
            session_factory=sf,
            k8s_client=coord.k8s_client,
            policy_config=coord.policy_config,
        )
        outcome = {
            "incident_id": inc_id,
            "decision_id": dec.id,
            "status": "recommended",
            "recommended_action": dec.recommended_action,
            "safety_approved": dec.safety_approved,
        }
    else:
        outcome = {"status": "simulation_started"}

    return {
        "scenario": body.scenario,
        "simulation": sim_state,
        "worker_heartbeats": check_worker_heartbeats("background-job-worker"),
        "recovery_pipeline": outcome,
    }


@router.post("/api/lab/restore")
def restore_lab_environment(user: DashboardUser = Depends(get_dashboard_user)):
    from backend.failure_simulator.simulator import assert_simulation_allowed, clear_all_simulations

    try:
        assert_simulation_allowed()
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))

    sf = _get_session_factory()
    stopped = clear_all_simulations(session_factory=sf)
    logger.info("Recovery Lab restored by %s (tenant=%s stopped=%s)", user.email, user.tenant_id, len(stopped))
    return {"status": "restored", "stopped_simulations": stopped}

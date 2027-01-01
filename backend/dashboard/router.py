import json
import logging
import os
import statistics
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import jwt
from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from fastapi.responses import HTMLResponse, StreamingResponse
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
)

from backend.observability.story_events import emit_story_event, list_story_events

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
        "error_rate_pct": '((sum by (service) (rate(http_errors_total[5m])) or (0 * sum by (service) (rate(http_requests_total[5m])))) / clamp_min(sum by (service) (rate(http_requests_total[5m])), 1e-9)) * 100',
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
        "metric_window": "5m",
        "prometheus_available": prom_ok,
        "series": series,
        "alerts": alerts,
    }


def _summarize_recovery_error(details: str | None) -> str:
    if not details:
        return ""
    text = details.strip()
    low = text.lower()
    if "(403)" in low or ("forbidden" in low and ("deployments" in low or "pods" in low or "rbac" in low)):
        return "Kubernetes RBAC denied access (403)"
    if "circuit breaker open" in low:
        return "Circuit breaker open"
    if "cooldown active" in low:
        return "Coordinator cooldown active"
    if "do not match any kubernetes pod" in low:
        return "Worker pod identity mismatch"
    if "canary_job_not_completed" in low:
        return "Canary job did not complete"
    first = text.splitlines()[0].strip()
    return first[:90] + ("…" if len(first) > 90 else "")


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

        verified_passed = sum(1 for h in histories if h.verification_status == "passed")
        verified_failed = sum(1 for h in histories if h.verification_status == "failed")
        verified_inconclusive = sum(1 for h in histories if h.verification_status == "inconclusive")

        from backend.observability.health import check_worker_heartbeats
        from sqlalchemy import text as _sql_text

        worker_hb = check_worker_heartbeats("background-job-worker")
        worker_metrics = _collect_prometheus_metrics("background-job-worker", prom_url)
        jobs_by_status: dict[str, int] | None = None
        try:
            rows = db.execute(_sql_text("SELECT status, count(*) FROM jobs GROUP BY status")).all()
            jobs_by_status = {str(st): int(cnt) for st, cnt in rows}
        except Exception:
            jobs_by_status = None

        return {
            "tenant_id": user.tenant_id,
            "metric_window": "5m",
            "services": services,
            "worker": {
                "component": "background-job-worker",
                "parent_service": "background-job-service",
                "status": worker_hb.get("status", "unknown"),
                "heartbeats": worker_hb,
                "metrics": worker_metrics,
                "jobs_by_status": jobs_by_status,
            },
            "stats": {
                "total_incidents": total_inc,
                "active_incidents": active_inc,
                "resolved_incidents": resolved_inc,
                "failed_incidents": failed_inc,
                "open_escalations": sum(1 for e in escalations if e.status in {"open", "acknowledged", "investigating"}),
                "total_recovery_attempts": len(histories),
                "successful_executions": len(success_hist),
                "failed_executions": len([h for h in completed_hist if h.outcome == "failed"]),
                "verified_passed": verified_passed,
                "verified_failed": verified_failed,
                "verified_inconclusive": verified_inconclusive,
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
    finally:
        db.close()

    res = _execute_coordinator_decision(decision_id, user.tenant_id, body.authorization_token)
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
            inc_row = db.get(IncidentRecord, e.incident_id)
            parsed_sum = json.loads(e.summary_json or "{}")
            out.append({
                "id": e.id,
                "incident_id": e.incident_id,
                "incident_status": inc_row.status if inc_row else "unknown",
                "decision_id": e.decision_id,
                "severity": e.severity,
                "team": e.team,
                "target_service": e.target_service,
                "status": e.status,
                "open_reason": parsed_sum.get("reason", ""),
                "assigned_to": e.assigned_to,
                "acknowledged_by": e.acknowledged_by,
                "acknowledged_at": e.acknowledged_at,
                "resolved_by": e.resolved_by,
                "resolved_at": e.resolved_at,
                "human_verification_status": e.human_verification_status,
                "notification_status": e.notification_status,
                "notification_reference": e.notification_reference,
                "notification_retry_count": e.notification_retry_count,
                "summary": parsed_sum,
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
                    "error_summary": _summarize_recovery_error(h.details) if h.outcome == "failed" else (h.details or ""),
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
        if pol is not None and pol.kill_switch:
            raise HTTPException(status_code=409, detail="Recovery kill switch is active for tenant")
    finally:
        db.close()

    res = _execute_coordinator_decision(body.decision_id, user.tenant_id, body.authorization_token)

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
        if verified_dec is None:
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
        allowed_pairs = [
            {"fault": f, "action": a, "target": t, "risk_level": str(v)}
            for (f, a, t), v in sorted(RISK_POLICY_TABLE.items())
            if f not in ALWAYS_ESCALATE_FAULTS
        ]
        server_limits = {
            "min_cooldown_seconds": SERVER_MIN_COOLDOWN_SECONDS,
            "max_cooldown_seconds": SERVER_MAX_COOLDOWN_SECONDS,
            "max_retries": SERVER_MAX_RETRIES,
            "max_replicas": SERVER_MAX_REPLICAS,
        }
        if row is None:
            return {
                "tenant_id": user.tenant_id,
                "autonomy_enabled": False,
                "enabled_pairs": [],
                "cooldown_seconds": 60,
                "max_retries": 2,
                "max_replicas": 5,
                "kill_switch": False,
                "allowed_policy_pairs": allowed_pairs,
                "server_limits": server_limits,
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
            "allowed_policy_pairs": allowed_pairs,
            "server_limits": server_limits,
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
                    "error_summary": _summarize_recovery_error(h.details) if h.outcome == "failed" else (h.details or ""),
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


def _coordinator_post(path: str, payload: dict[str, Any]) -> dict[str, Any]:
    coordinator_url = os.getenv("RECOVERY_COORDINATOR_URL", "http://recovery-coordinator:8000").rstrip("/")
    service_token = os.getenv("SERVICE_API_KEY", "").strip()
    if not service_token:
        raise HTTPException(status_code=503, detail="Recovery Coordinator credentials are not configured")
    if not service_token.isascii() or any(ord(char) < 33 or ord(char) > 126 for char in service_token):
        raise HTTPException(status_code=503, detail="Recovery Coordinator credentials have invalid encoding")
    try:
        response = httpx.post(
            f"{coordinator_url}{path}",
            json=payload,
            headers={"X-Service-Token": service_token},
            # Worker application-level canary verification is bounded at 65 seconds.
            timeout=90.0,
        )
        response.raise_for_status()
        return response.json()
    except httpx.HTTPStatusError as exc:
        raise HTTPException(status_code=exc.response.status_code, detail="Recovery Coordinator rejected request")
    except httpx.RequestError as exc:
        raise HTTPException(status_code=503, detail="Recovery Coordinator unavailable") from exc


def _run_lab_recovery(
    incident_id: int,
    tenant_id: str,
    metrics_override: dict[str, float] | None = None,
    app_signals_override: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return _coordinator_post("/internal/lab/recover", {
        "incident_id": incident_id,
        "tenant_id": tenant_id,
        "metrics_override": metrics_override,
        "app_signals_override": app_signals_override,
    })


def _execute_coordinator_decision(decision_id: int, tenant_id: str, authorization_token: str | None) -> dict[str, Any]:
    return _coordinator_post("/internal/decisions/execute", {
        "decision_id": decision_id,
        "tenant_id": tenant_id,
        "authorization_token": authorization_token,
    })


@router.post("/api/lab/trigger")
def trigger_lab_scenario(
    body: LabTriggerRequest,
    user: DashboardUser = Depends(get_dashboard_user),
):
    from backend.failure_simulator.simulator import assert_simulation_allowed, start_simulation
    from backend.observability.health import check_worker_heartbeats, expire_worker_heartbeat
    from backend.recovery_intelligence.service import recommend_for_incident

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

    # For api_gateway_http_500, send real HTTP requests through the gateway proxy so
    # forward_request() emits actual HTTP 500 responses and MetricsMiddleware records them.
    probe_results: dict[str, Any] | None = None
    real_metrics_override: dict[str, Any] | None = None
    real_app_signals_override: dict[str, Any] | None = None
    if body.scenario == "api_gateway_http_500":
        probe_url = os.getenv("API_GATEWAY_URL", "http://127.0.0.1:8000").rstrip("/") + "/auth/health"
        statuses: list[int] = []
        with httpx.Client(timeout=3.0) as client:
            for _ in range(5):
                try:
                    resp = client.get(probe_url)
                    statuses.append(resp.status_code)
                except Exception:
                    statuses.append(0)
        err_500_count = sum(1 for s in statuses if s >= 500)
        measured_rate = round(err_500_count / len(statuses), 4) if statuses else 0.0
        probe_results = {
            "url": probe_url,
            "requests": len(statuses),
            "http_5xx_count": err_500_count,
            "statuses": statuses,
            "measured_http_error_rate": measured_rate,
        }
        if err_500_count > 0:
            real_metrics_override = {"http_error_rate": measured_rate}
    elif body.scenario == "api_gateway_latency":
        import time as _time

        probe_url = os.getenv("API_GATEWAY_URL", "http://127.0.0.1:8000").rstrip("/") + "/auth/health"
        statuses = []
        latencies_sec: list[float] = []
        with httpx.Client(timeout=5.0) as client:
            for _ in range(3):
                t0 = _time.perf_counter()
                try:
                    resp = client.get(probe_url)
                    statuses.append(resp.status_code)
                    latencies_sec.append(_time.perf_counter() - t0)
                except Exception:
                    statuses.append(0)
                    latencies_sec.append(_time.perf_counter() - t0)
        sorted_lat = sorted(latencies_sec)
        p95_idx = max(0, min(len(sorted_lat) - 1, int(round(0.95 * (len(sorted_lat) - 1)))))
        measured_p95 = round(sorted_lat[p95_idx], 4) if sorted_lat else 0.0
        probe_results = {
            "url": probe_url,
            "requests": len(statuses),
            "statuses": statuses,
            "latencies_ms": [round(x * 1000.0, 1) for x in latencies_sec],
            "measured_p95_latency_seconds": measured_p95,
        }
        if sorted_lat:
            real_metrics_override = {"p95_latency_seconds": measured_p95}
    elif body.scenario == "kafka_lag":
        import time as _time

        bootstrap = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "kafka:9092")
        topic = "background-jobs"
        group_id = "background-job-workers"
        probe_count = 120
        published = 0
        measured_lag: int | None = None
        probe_error: str | None = None
        # Wait past worker consumer.poll(timeout_ms=2000) so workers enter the paused
        # branch before probe messages are produced.
        _time.sleep(2.5)
        try:
            from kafka import KafkaConsumer, KafkaProducer, TopicPartition

            producer = KafkaProducer(
                bootstrap_servers=bootstrap,
                value_serializer=lambda v: json.dumps(v).encode("utf-8"),
                request_timeout_ms=5000,
            )
            try:
                for i in range(probe_count):
                    producer.send(topic, {"event_type": "self_heal_lag_probe", "probe": True, "seq": i})
                    published += 1
                producer.flush(timeout=5)
            finally:
                producer.close()

            consumer = KafkaConsumer(
                bootstrap_servers=bootstrap,
                group_id=group_id,
                enable_auto_commit=False,
                request_timeout_ms=5000,
            )
            try:
                parts = consumer.partitions_for_topic(topic) or set()
                tps = [TopicPartition(topic, p) for p in sorted(parts)]
                if tps:
                    end_offsets = consumer.end_offsets(tps)
                    total_lag = 0
                    for tp in tps:
                        committed = consumer.committed(tp)
                        total_lag += max(0, int(end_offsets.get(tp, 0)) - int(committed if committed is not None else 0))
                    measured_lag = total_lag
            finally:
                consumer.close()
        except Exception as exc:
            probe_error = f"{type(exc).__name__}: {exc}"

        probe_results = {
            "topic": topic,
            "group_id": group_id,
            "published_messages": published,
            "measured_kafka_consumer_lag": measured_lag,
        }
        if probe_error:
            probe_results["error"] = probe_error
        if measured_lag is not None:
            real_metrics_override = {"kafka_consumer_lag": float(measured_lag)}
    elif body.scenario == "postgres_failure":
        probe_url = os.getenv("AUTH_SERVICE_URL", "http://auth-service:8000").rstrip("/") + "/health"
        statuses = []
        with httpx.Client(timeout=3.0) as client:
            for _ in range(3):
                try:
                    resp = client.get(probe_url)
                    statuses.append(resp.status_code)
                except Exception:
                    statuses.append(0)
        fail_count = sum(1 for s in statuses if s >= 500 or s == 0)
        measured_rate = round(fail_count / len(statuses), 4) if statuses else 0.0
        probe_results = {
            "url": probe_url,
            "requests": len(statuses),
            "failure_count": fail_count,
            "statuses": statuses,
            "measured_http_error_rate": measured_rate,
            "postgres_healthy": fail_count == 0,
        }
        if fail_count > 0:
            real_metrics_override = {"http_error_rate": measured_rate}
            real_app_signals_override = {"postgres_healthy": False, "db_connections_pct": 100.0}
    elif body.scenario == "integration_rate_limit":
        probe_url = os.getenv("INTEGRATION_SERVICE_URL", "http://integration-service:8000").rstrip("/") + "/simulation/probe"
        statuses = []
        with httpx.Client(timeout=3.0) as client:
            for _ in range(5):
                try:
                    resp = client.get(probe_url)
                    statuses.append(resp.status_code)
                except Exception:
                    statuses.append(0)
        rl_count = sum(1 for s in statuses if s == 429 or s >= 500)
        measured_rate = round(rl_count / len(statuses), 4) if statuses else 0.0
        probe_results = {
            "url": probe_url,
            "requests": len(statuses),
            "http_429_count": sum(1 for s in statuses if s == 429),
            "statuses": statuses,
            "measured_http_error_rate": measured_rate,
            "measured_external_api_failure_rate": measured_rate,
        }
        if rl_count > 0:
            real_metrics_override = {
                "http_error_rate": measured_rate,
                "external_api_failure_rate": measured_rate,
            }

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
    emit_story_event(
        sf,
        tenant_id=user.tenant_id,
        incident_id=inc_id,
        node=target_service,
        event_type="injected",
        status="injected",
        source="operator",
        detail=f"Simulation injected: {body.scenario} ({sim_failure_type}) for {body.duration_seconds}s",
    )

    logger.warning(
        "Recovery Lab triggered by %s (tenant=%s scenario=%s incident_id=%s)",
        user.email,
        user.tenant_id,
        body.scenario,
        inc_id,
    )

    # 2. Run Self-Heal intelligence & safety pipeline (real telemetry only, never bypassing policies).
    if body.auto_recover and inc_id is not None:
        outcome = _run_lab_recovery(
            inc_id,
            user.tenant_id,
            metrics_override=real_metrics_override,
            app_signals_override=real_app_signals_override,
        )
    elif inc_id is not None:
        coord = RecoveryCoordinator(session_factory=sf)
        dec = recommend_for_incident(
            incident_id=inc_id,
            session_factory=sf,
            k8s_client=coord.k8s_client,
            policy_config=coord.policy_config,
            metrics_override=real_metrics_override,
            app_signals_override=real_app_signals_override,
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

    result: dict[str, Any] = {
        "scenario": body.scenario,
        "simulation": sim_state,
        "worker_heartbeats": check_worker_heartbeats("background-job-worker"),
        "recovery_pipeline": outcome,
    }
    if probe_results is not None:
        probe_key = {
            "kafka_lag": "kafka_probe",
            "postgres_failure": "postgres_probe",
            "integration_rate_limit": "integration_probe",
        }.get(body.scenario, "http_probe")
        result[probe_key] = probe_results
    return result


@router.post("/api/lab/restore")
def restore_lab_environment(user: DashboardUser = Depends(get_dashboard_user)):
    from backend.failure_simulator.simulator import assert_simulation_allowed, clear_all_simulations

    try:
        assert_simulation_allowed()
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))

    sf = _get_session_factory()
    stopped = clear_all_simulations(session_factory=sf)
    emit_story_event(
        sf,
        tenant_id=user.tenant_id,
        node="platform",
        event_type="restored",
        status="restored",
        source="operator",
        detail=f"Environment restored ({len(stopped)} active simulation(s) stopped; restore != verified recovery)",
    )
    logger.info("Recovery Lab restored by %s (tenant=%s stopped=%s)", user.email, user.tenant_id, len(stopped))
    return {"status": "restored", "stopped_simulations": stopped}


_TOPOLOGY_NODES: list[dict[str, Any]] = [
    {"id": "api-gateway", "label": "API Gateway", "kind": "service", "x": 115, "y": 185},
    {"id": "auth-service", "label": "Auth Service", "kind": "service", "x": 355, "y": 60},
    {"id": "project-task-service", "label": "Project & Task", "kind": "service", "x": 355, "y": 140},
    {"id": "background-job-service", "label": "Background Jobs", "kind": "service", "x": 355, "y": 230},
    {"id": "background-job-worker", "label": "Job Worker (x2)", "kind": "subcomponent", "parent": "background-job-service", "x": 575, "y": 205},
    {"id": "background-job-scheduler", "label": "Job Scheduler", "kind": "subcomponent", "parent": "background-job-service", "x": 575, "y": 270},
    {"id": "notification-service", "label": "Notifications", "kind": "service", "x": 355, "y": 320},
    {"id": "integration-service", "label": "Integrations", "kind": "service", "x": 575, "y": 60},
    {"id": "postgres", "label": "PostgreSQL", "kind": "infra", "x": 815, "y": 95},
    {"id": "redis", "label": "Redis", "kind": "infra", "x": 815, "y": 195},
    {"id": "kafka", "label": "Kafka", "kind": "infra", "x": 815, "y": 295},
]

_TOPOLOGY_EDGES: list[dict[str, Any]] = [
    {"from": "api-gateway", "to": "auth-service", "protocol": "http"},
    {"from": "api-gateway", "to": "project-task-service", "protocol": "http"},
    {"from": "api-gateway", "to": "background-job-service", "protocol": "http"},
    {"from": "api-gateway", "to": "notification-service", "protocol": "http"},
    {"from": "api-gateway", "to": "integration-service", "protocol": "http"},
    {"from": "background-job-service", "to": "background-job-worker", "protocol": "kafka", "topic": "background-jobs"},
    {"from": "background-job-service", "to": "background-job-scheduler", "protocol": "sql"},
    {"from": "auth-service", "to": "postgres", "protocol": "sql"},
    {"from": "auth-service", "to": "redis", "protocol": "redis"},
    {"from": "project-task-service", "to": "postgres", "protocol": "sql"},
    {"from": "project-task-service", "to": "redis", "protocol": "redis"},
    {"from": "background-job-service", "to": "postgres", "protocol": "sql"},
    {"from": "background-job-service", "to": "redis", "protocol": "redis"},
    {"from": "background-job-service", "to": "kafka", "protocol": "kafka", "topic": "background-jobs"},
    {"from": "background-job-worker", "to": "postgres", "protocol": "sql"},
    {"from": "background-job-worker", "to": "redis", "protocol": "redis"},
    {"from": "background-job-worker", "to": "kafka", "protocol": "kafka", "topic": "background-jobs"},
    {"from": "background-job-scheduler", "to": "postgres", "protocol": "sql"},
    {"from": "background-job-scheduler", "to": "redis", "protocol": "redis"},
    {"from": "background-job-scheduler", "to": "kafka", "protocol": "kafka", "topic": "background-jobs"},
    {"from": "notification-service", "to": "postgres", "protocol": "sql"},
    {"from": "notification-service", "to": "redis", "protocol": "redis"},
    {"from": "notification-service", "to": "kafka", "protocol": "kafka", "topic": "notification-events"},
    {"from": "integration-service", "to": "postgres", "protocol": "sql"},
    {"from": "integration-service", "to": "redis", "protocol": "redis"},
]


@router.get("/api/topology")
def get_topology(user: DashboardUser = Depends(get_dashboard_user)):
    """Authenticated real service dependency topology (no secrets)."""
    return {
        "nodes": _TOPOLOGY_NODES,
        "edges": _TOPOLOGY_EDGES,
    }


@router.get("/api/story/events")
def get_story_events(
    after_seq: int = 0,
    incident_id: int | None = None,
    limit: int = 100,
    user: DashboardUser = Depends(get_dashboard_user),
):
    sf = _get_session_factory()
    if incident_id is not None:
        db = sf()
        try:
            inc = db.get(IncidentRecord, incident_id)
            if inc is not None and inc.tenant_id != user.tenant_id:
                raise HTTPException(status_code=403, detail="Cross-tenant access denied")
        finally:
            db.close()
    events = list_story_events(
        sf,
        tenant_id=user.tenant_id,
        after_seq=after_seq,
        incident_id=incident_id,
        limit=limit,
    )
    last_seq = events[-1]["seq"] if events else max(0, int(after_seq))
    return {"events": events, "last_seq": last_seq}


@router.get("/api/story/stream")
async def stream_story_events(
    request: Request,
    after_seq: int = 0,
    incident_id: int | None = None,
    last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
    user: DashboardUser = Depends(get_dashboard_user),
):
    """SSE stream via Authorization header (never token in URL) with resume + keepalive."""
    import asyncio

    cursor = max(0, int(after_seq))
    if last_event_id:
        try:
            cursor = max(cursor, int(last_event_id.strip()))
        except ValueError:
            pass
    sf = _get_session_factory()
    if incident_id is not None:
        db = sf()
        try:
            inc = db.get(IncidentRecord, incident_id)
            if inc is not None and inc.tenant_id != user.tenant_id:
                raise HTTPException(status_code=403, detail="Cross-tenant access denied")
        finally:
            db.close()

    async def event_gen():
        nonlocal cursor
        idle_ticks = 0
        # Send up to 30 iterations (~45s) per stream connection; client resumes seamlessly via Last-Event-ID.
        for _ in range(30):
            if await request.is_disconnected():
                break
            batch = list_story_events(
                sf,
                tenant_id=user.tenant_id,
                after_seq=cursor,
                incident_id=incident_id,
                limit=50,
            )
            if batch:
                idle_ticks = 0
                for ev in batch:
                    cursor = ev["seq"]
                    yield f"id: {ev['seq']}\ndata: {json.dumps(ev)}\n\n"
            else:
                idle_ticks += 1
                if idle_ticks % 2 == 0:
                    yield ": keepalive\n\n"
            await asyncio.sleep(1.5)

    return StreamingResponse(
        event_gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.get("/api/story")
def get_live_system_story(
    incident_id: int | None = None,
    user: DashboardUser = Depends(get_dashboard_user),
):
    """Real-time snapshot for the Live System Story view (no fabricated states or metrics)."""
    from backend.failure_simulator.simulator import is_simulation_allowed, list_active_simulations
    from backend.observability.health import check_worker_heartbeat, check_worker_heartbeats

    raw_sims = list_active_simulations()
    active_sims: dict[str, dict[str, Any]] = raw_sims if isinstance(raw_sims, dict) else {}
    sim_targets = {str(k): v for k, v in active_sims.items() if isinstance(v, dict)}
    worker_hb = check_worker_heartbeats("background-job-worker")
    scheduler_hb = check_worker_heartbeat("background-job-scheduler")
    services: dict[str, dict[str, Any]] = {}
    prom_url = os.getenv("PROMETHEUS_URL", "http://prometheus:9090").rstrip("/")
    with httpx.Client(timeout=1.5) as client:
        for svc, url in SERVICE_PROBE_URLS.items():
            if svc == "api-gateway":
                gw_sim = sim_targets.get("api-gateway")
                services[svc] = {
                    "status": "degraded" if gw_sim else "healthy",
                    "dependencies": {},
                    "metrics": _collect_prometheus_metrics(svc, prom_url),
                }
                continue
            try:
                r = client.get(url)
                data = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
                st = "healthy" if r.status_code == 200 else "failed"
                services[svc] = {
                    "status": st,
                    "dependencies": data.get("dependencies", {}),
                    "metrics": _collect_prometheus_metrics(svc, prom_url),
                }
            except Exception:
                services[svc] = {"status": "failed", "dependencies": {}, "metrics": {}}

    services["background-job-worker"] = {
        "status": worker_hb.get("status", "unknown"),
        "healthy_workers": worker_hb.get("healthy_workers") or [],
        "stale_workers": worker_hb.get("stale_workers") or [],
        "metrics": _collect_prometheus_metrics("background-job-worker", prom_url),
    }
    sched_status = "healthy" if scheduler_hb == "healthy" else ("unknown" if scheduler_hb == "not_configured" else "unhealthy")
    services["background-job-scheduler"] = {
        "status": sched_status,
        "heartbeat": scheduler_hb,
        "metrics": {},
    }

    # Real traffic measurement (used so edge flow animates ONLY when measured traffic exists)
    traffic_rps: dict[str, float] = {}
    with httpx.Client(timeout=1.5) as client:
        try:
            tr = client.get(
                f"{prom_url}/api/v1/query",
                params={"query": "sum by (service) (rate(http_requests_total[5m]))"},
            )
            if tr.status_code == 200:
                for item in tr.json().get("data", {}).get("result", []):
                    svc_name = str(item.get("metric", {}).get("service") or "")
                    val = float(item["value"][1])
                    if svc_name and val == val:
                        traffic_rps[svc_name] = round(val, 4)
        except Exception:
            pass

    # Derive real dependency states from live simulations + probed service deps
    deps_status = {
        "postgres": "failed" if "postgres" in sim_targets else "healthy",
        "redis": "healthy",
        "kafka": "degraded" if "kafka" in sim_targets else "healthy",
    }
    if "integration-service" in sim_targets and services.get("integration-service", {}).get("status") == "healthy":
        services["integration-service"]["status"] = "degraded"
    if "postgres" in sim_targets:
        for dep_svc in ("auth-service", "project-task-service", "background-job-service", "notification-service"):
            if dep_svc in services and services[dep_svc]["status"] == "healthy":
                services[dep_svc]["status"] = "at_risk"

    sf = _get_session_factory()
    db = sf()
    try:
        recent_incidents = [
            {"id": i.id, "affected_service": i.affected_service, "failure_type": i.failure_type, "status": i.status}
            for i in db.scalars(
                select(IncidentRecord)
                .where(IncidentRecord.tenant_id == user.tenant_id)
                .order_by(IncidentRecord.id.desc())
                .limit(15)
            ).all()
        ]
        if incident_id is not None:
            inc = db.get(IncidentRecord, incident_id)
            if inc is not None and inc.tenant_id != user.tenant_id:
                raise HTTPException(status_code=403, detail="Cross-tenant access denied")
        else:
            inc = db.scalar(
                select(IncidentRecord)
                .where(IncidentRecord.tenant_id == user.tenant_id)
                .order_by(IncidentRecord.id.desc())
            )

        if inc is None:
            return {
                "stage": "healthy_baseline" if not sim_targets else "failure_triggered",
                "simulation_allowed": is_simulation_allowed(),
                "active_simulations": active_sims,
                "services": services,
                "dependencies": deps_status,
                "traffic_rps": traffic_rps,
                "recent_incidents": recent_incidents,
                "incident": None,
                "ml_finding": None,
                "decision": None,
                "recovery_history": None,
                "escalation": None,
                "events": [],
                "polled_at": datetime.now(timezone.utc).isoformat(),
            }

        anoms = db.scalars(
            select(AnomalyFinding)
            .where(AnomalyFinding.incident_id == inc.id)
            .order_by(AnomalyFinding.id.desc())
        ).all()
        decs = db.scalars(
            select(RecoveryDecisionRecord)
            .where(
                RecoveryDecisionRecord.incident_id == inc.id,
                RecoveryDecisionRecord.tenant_id == user.tenant_id,
            )
            .order_by(RecoveryDecisionRecord.id.desc())
        ).all()
        hist = db.scalar(
            select(RecoveryHistory)
            .where(RecoveryHistory.incident_id == inc.id)
            .order_by(RecoveryHistory.id.desc())
        )
        esc = db.scalar(
            select(EscalationRecord)
            .where(
                EscalationRecord.incident_id == inc.id,
                EscalationRecord.tenant_id == user.tenant_id,
            )
            .order_by(EscalationRecord.id.desc())
        )

        # Link exact executed decision via recovery_history_id when available
        dec = None
        if hist is not None:
            dec = next((d for d in decs if d.recovery_history_id == hist.id), None)
        if dec is None:
            dec = next((d for d in decs if d.execution_status != "not_executed"), None)
        if dec is None and decs:
            dec = decs[0]

        ml = anoms[0] if anoms else None
        av = json.loads(dec.app_verification_json or "null") if (dec and dec.app_verification_json) else None

        # Derive honest lifecycle stage strictly from persisted state (no green without verified recovery)
        has_verified_pass = (
            (dec is not None and dec.outcome_verified)
            or (hist is not None and hist.verification_status == "passed")
        )
        if inc.status == "resolved" and has_verified_pass:
            stage = "verified_resolved"
        elif inc.status == "failed" or (hist is not None and hist.outcome == "failed"):
            stage = "failed"
        elif esc is not None and esc.status in {"open", "acknowledged", "investigating"}:
            stage = "escalated"
        elif dec is not None and not dec.safety_approved:
            stage = "blocked"
        elif hist is not None and hist.outcome == "pending":
            stage = "recovering"
        elif dec is not None:
            stage = "ai_diagnosis"
        elif ml is not None:
            stage = "impact_detected"
        else:
            stage = "failure_triggered"

        events: list[dict[str, Any]] = []
        if inc.detected_at:
            events.append({
                "stage": "detection",
                "timestamp": inc.detected_at.isoformat(),
                "status": inc.severity,
                "label": f"Incident #{inc.id} detected on {inc.affected_service} ({inc.failure_type})",
            })
        if ml is not None and ml.detected_at:
            events.append({
                "stage": "ml_finding",
                "timestamp": ml.detected_at.isoformat(),
                "status": "anomaly" if ml.is_anomaly else "normal",
                "label": f"{ml.detector_source}: {ml.anomaly_type} (score {ml.anomaly_score:.3f})",
            })
        if dec is not None and dec.created_at:
            events.append({
                "stage": "ai_diagnosis",
                "timestamp": dec.created_at.isoformat(),
                "status": dec.recommender_source,
                "label": f"Diagnosis: {dec.diagnosed_root_cause} → {dec.recommended_action} (confidence {dec.confidence:.2f})",
            })
            events.append({
                "stage": "safety_decision",
                "timestamp": dec.created_at.isoformat(),
                "status": "approved" if dec.safety_approved else "rejected",
                "label": f"Safety {'APPROVED' if dec.safety_approved else 'REJECTED'} · Approval: {dec.approval_status}",
            })
        if hist is not None and hist.started_at:
            events.append({
                "stage": "recovery_execution",
                "timestamp": hist.started_at.isoformat(),
                "status": hist.outcome,
                "label": f"Coordinator executed {hist.recovery_action} (attempt #{hist.attempt_number}) → {hist.outcome}",
            })
        if hist is not None and hist.completed_at and hist.verification_status:
            events.append({
                "stage": "verification",
                "timestamp": hist.completed_at.isoformat(),
                "status": hist.verification_status,
                "label": f"Application verification: {hist.verification_status}",
            })
        if esc is not None and esc.created_at:
            events.append({
                "stage": "escalation",
                "timestamp": esc.created_at.isoformat(),
                "status": esc.status,
                "label": f"Escalation #{esc.id} routed to {esc.team} ({esc.notification_status})",
            })
        if inc.resolved_at:
            events.append({
                "stage": "outcome",
                "timestamp": inc.resolved_at.isoformat(),
                "status": inc.status,
                "label": f"Final outcome: {inc.status}",
            })
        events.sort(key=lambda e: e["timestamp"])

        return {
            "stage": stage,
            "simulation_allowed": is_simulation_allowed(),
            "active_simulations": active_sims,
            "services": services,
            "dependencies": deps_status,
            "traffic_rps": traffic_rps,
            "recent_incidents": recent_incidents,
            "incident": {
                "id": inc.id,
                "affected_service": inc.affected_service,
                "failure_type": inc.failure_type,
                "severity": inc.severity,
                "status": inc.status,
                "detected_at": inc.detected_at,
                "resolved_at": inc.resolved_at,
            },
            "ml_finding": {
                "detector_source": ml.detector_source,
                "anomaly_type": ml.anomaly_type,
                "anomaly_score": ml.anomaly_score,
                "is_anomaly": ml.is_anomaly,
                "detection_latency_ms": ml.detection_latency_ms,
                "metrics": json.loads(ml.metrics_json or "{}"),
            } if ml else None,
            "decision": {
                "id": dec.id,
                "recommender_source": dec.recommender_source,
                "model_name": dec.model_name,
                "diagnosed_root_cause": dec.diagnosed_root_cause,
                "recommended_action": dec.recommended_action,
                "confidence": dec.confidence,
                "reasoning": dec.reasoning,
                "safety_approved": dec.safety_approved,
                "safety_reasons": json.loads(dec.safety_reasons_json or "[]"),
                "approval_status": dec.approval_status,
                "execution_status": dec.execution_status,
                "app_verification_status": dec.app_verification_status,
                "app_verification": av,
                "outcome_verified": dec.outcome_verified,
            } if dec else None,
            "recovery_history": {
                "id": hist.id,
                "action": hist.recovery_action,
                "attempt": hist.attempt_number,
                "target": hist.target_resource,
                "outcome": hist.outcome,
                "verification_status": hist.verification_status,
                "error_summary": _summarize_recovery_error(hist.details) if hist.outcome == "failed" else (hist.details or ""),
                "started_at": hist.started_at,
                "completed_at": hist.completed_at,
            } if hist else None,
            "escalation": {
                "id": esc.id,
                "team": esc.team,
                "status": esc.status,
                "notification_status": esc.notification_status,
                "open_reason": json.loads(esc.summary_json or "{}").get("reason", ""),
            } if esc else None,
            "events": events,
            "polled_at": datetime.now(timezone.utc).isoformat(),
        }
    finally:
        db.close()

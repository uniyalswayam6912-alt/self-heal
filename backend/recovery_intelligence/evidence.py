import hashlib
import json
import logging
import os
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from sqlalchemy import func, select, text

from backend.observability.incidents import (
    IncidentRecord,
    RecoveryDecisionRecord,
    RecoveryHistory,
)
from backend.observability.logging import redact_secrets

logger = logging.getLogger(__name__)

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_SIM_TERMS_RE = re.compile(
    r"(?i)\b(sim:[a-z0-9_]+|simulat(?:ed|ion|or)|fault[_\s-]?injection|scenario[_\s-]?name|expected[_\s-]?outcome)\b"
)


def sanitize_text(value: str | None, max_len: int = 400) -> str:
    """Redact secrets, emails/PII, and strip fault-injection/simulator metadata."""
    if not value:
        return ""
    cleaned = redact_secrets(str(value))
    cleaned = _EMAIL_RE.sub("[EMAIL_REDACTED]", cleaned)
    cleaned = _SIM_TERMS_RE.sub("[FILTERED]", cleaned)
    cleaned = " ".join(cleaned.split())
    return cleaned[:max_len]


def sanitize_log_lines(lines: list[str] | None, max_lines: int = 12) -> list[str]:
    if not lines:
        return []
    out: list[str] = []
    for raw in lines:
        lower = str(raw).lower()
        # Drop any line originating from fault injection or simulation metadata.
        if any(tok in lower for tok in ("failure_simulator", "simulation", "sim:", "fault_injection")):
            continue
        cleaned = sanitize_text(raw, max_len=240)
        if cleaned:
            out.append(cleaned)
        if len(out) >= max_lines:
            break
    return out


def normalize_failure_signal(failure_type: str | None) -> str:
    """Convert raw incident failure_type into a neutral operational category (no sim: labels)."""
    if not failure_type:
        return "unspecified_degradation"
    ft = str(failure_type).strip().lower()
    if ft.startswith("sim:"):
        return "operational_anomaly"
    if _SIM_TERMS_RE.search(ft):
        return "operational_anomaly"
    return sanitize_text(ft, max_len=80)


@dataclass(frozen=True)
class OperationalEvidence:
    incident_id: int
    affected_service: str
    severity: str
    incident_status: str
    failure_signal: str
    description: str
    metrics: dict[str, Any] = field(default_factory=dict)
    k8s_state: dict[str, Any] = field(default_factory=dict)
    app_signals: dict[str, Any] = field(default_factory=dict)
    recent_logs: list[str] = field(default_factory=list)
    recent_recovery_history: list[dict[str, Any]] = field(default_factory=list)
    verified_outcomes: list[dict[str, Any]] = field(default_factory=list)
    ml_findings: dict[str, Any] = field(default_factory=dict)
    collected_at: str = ""

    def to_sanitized_dict(self) -> dict[str, Any]:
        return asdict(self)

    def evidence_fingerprint(self) -> str:
        """Stable fingerprint preserving incident, K8s, and safety-relevant signal buckets while ignoring harmless drift."""
        m = self.metrics or {}
        app = self.app_signals or {}
        jobs_by_status = app.get("jobs_by_status") or {}

        def _bucket(val: Any, thresholds: tuple[float, ...]) -> int:
            if val is None:
                return -1
            num = float(val)
            for idx, t in enumerate(thresholds):
                if num < t:
                    return idx
            return len(thresholds)

        payload = {
            "incident_id": self.incident_id,
            "affected_service": self.affected_service,
            "incident_status": self.incident_status,
            "failure_signal": self.failure_signal,
            "k8s_state": {
                "replicas": self.k8s_state.get("replicas"),
                "ready_replicas": self.k8s_state.get("ready_replicas"),
                "available_replicas": self.k8s_state.get("available_replicas"),
            },
            "metric_buckets": {
                "http_error_rate": _bucket(m.get("http_error_rate"), (0.01, 0.05, 0.2)),
                "p95_latency_seconds": _bucket(m.get("p95_latency_seconds"), (0.5, 1.0, 3.0)),
                "kafka_consumer_lag": _bucket(m.get("kafka_consumer_lag"), (10, 100, 500)),
                "external_api_failure_rate": _bucket(m.get("external_api_failure_rate"), (0.05, 0.1, 0.25)),
                "job_failure_rate": _bucket(m.get("job_failure_rate"), (0.01, 0.05, 0.25)),
            },
            "safety_signals": {
                "db_connections_bucket": _bucket(app.get("db_connections_pct"), (50, 75, 85, 95)),
                "queued_jobs_bucket": _bucket(jobs_by_status.get("queued"), (10, 50, 100)),
                "failed_jobs_nonzero": int(jobs_by_status.get("failed", 0) or 0) > 0,
                "postgres_healthy": app.get("postgres_healthy"),
                "redis_healthy": app.get("redis_healthy"),
                "kafka_healthy": app.get("kafka_healthy"),
                "worker_heartbeats_healthy": app.get("worker_heartbeats_healthy"),
            },
            "recent_recovery_count": len(self.recent_recovery_history),
        }
        canonical = json.dumps(payload, sort_keys=True, default=str)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _query_prometheus(prom_url: str, query: str) -> float | None:
    try:
        with httpx.Client(timeout=2.5) as client:
            resp = client.get(f"{prom_url}/api/v1/query", params={"query": query})
        if resp.status_code != 200:
            return None
        results = resp.json().get("data", {}).get("result", [])
        if not results:
            return None
        return float(results[0]["value"][1])
    except Exception:
        logger.debug("Prometheus query failed: %s", query, exc_info=True)
        return None


def _collect_prometheus_metrics(service: str, prom_url: str) -> dict[str, Any]:
    metrics: dict[str, Any] = {}
    queries = {
        "http_error_rate": (
            f'(sum(rate(http_errors_total{{service="{service}"}}[5m])) or (0 * sum(rate(http_requests_total{{service="{service}"}}[5m])))) / '
            f'clamp_min(sum(rate(http_requests_total{{service="{service}"}}[5m])), 1e-9)'
        ),
        "p95_latency_seconds": (
            f'histogram_quantile(0.95, sum by (le) (rate(http_request_duration_seconds_bucket{{service="{service}"}}[5m])))'
        ),
        "cpu_percent": f'selfheal_process_cpu_percent{{service="{service}"}}',
        "memory_rss_mb": f'selfheal_process_memory_rss_bytes{{service="{service}"}} / (1024 * 1024)',
        "kafka_consumer_lag": f'sum(kafka_consumer_lag{{service="{service}"}})',
        "external_api_failure_rate": f'sum(rate(external_api_failures_total{{service="{service}"}}[5m]))',
        "job_failure_rate": 'sum(rate(background_jobs_total{status="failed"}[5m]))',
    }
    for key, expr in queries.items():
        val = _query_prometheus(prom_url, expr)
        if val is not None and val == val:  # filter NaN
            metrics[key] = round(val, 4)
    return metrics


def _collect_k8s_state(service: str, k8s_client=None) -> dict[str, Any]:
    if k8s_client is None:
        return {}
    try:
        k8s_client._ensure_clients()
        dep = k8s_client._apps_v1.read_namespaced_deployment(
            name=service,
            namespace=k8s_client.namespace,
        )
        return {
            "replicas": int(dep.spec.replicas or 1),
            "ready_replicas": int(dep.status.ready_replicas or 0),
            "available_replicas": int(dep.status.available_replicas or 0),
            "updated_replicas": int(dep.status.updated_replicas or 0),
        }
    except Exception:
        logger.debug("K8s state unavailable for %s", service, exc_info=True)
        return {}


def _check_kafka_tcp() -> bool:
    import socket

    servers = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "kafka:9092")
    for entry in servers.split(","):
        host_port = entry.strip()
        if not host_port:
            continue
        host, _, port_str = host_port.partition(":")
        try:
            port = int(port_str or "9092")
            with socket.create_connection((host, port), timeout=1.5):
                return True
        except Exception:
            continue
    return False


def _collect_app_signals(db) -> dict[str, Any]:
    from backend.observability.health import check_redis, check_worker_heartbeats

    signals: dict[str, Any] = {}
    try:
        db.execute(text("SELECT 1"))
        signals["postgres_healthy"] = True
    except Exception:
        signals["postgres_healthy"] = False

    redis_status = check_redis()
    if redis_status != "not_configured":
        signals["redis_healthy"] = (redis_status == "healthy")

    signals["kafka_healthy"] = _check_kafka_tcp()

    try:
        conn_pct = db.execute(
            text(
                "SELECT (COUNT(*)::float / NULLIF(current_setting('max_connections')::float, 0)) * 100.0 "
                "FROM pg_stat_activity"
            )
        ).scalar()
        if conn_pct is not None:
            signals["db_connections_pct"] = round(float(conn_pct), 2)
    except Exception:
        # Non-Postgres (e.g., SQLite in unit tests) or query error: leave absent rather than fabricating.
        pass

    try:
        hb = check_worker_heartbeats("background-job-worker")
        hb_status = hb.get("status")
        if hb_status in {"healthy", "degraded", "unhealthy"}:
            signals["worker_heartbeats"] = hb
            signals["worker_heartbeats_healthy"] = (hb_status == "healthy")
    except Exception:
        pass

    try:
        rows = db.execute(
            text("SELECT status, COUNT(id) FROM jobs GROUP BY status")
        ).all()
        if rows:
            signals["jobs_by_status"] = {str(s): int(c) for s, c in rows}
    except Exception:
        pass
    try:
        dup_notifications = db.execute(
            text(
                "SELECT COUNT(*) FROM ("
                "SELECT event_id FROM notifications WHERE event_id IS NOT NULL "
                "GROUP BY event_id HAVING COUNT(*) > 1) AS d"
            )
        ).scalar()
        if dup_notifications is not None:
            signals["duplicate_notification_events"] = int(dup_notifications)
    except Exception:
        pass
    return signals


def get_verified_outcomes(session_factory, affected_service: str | None = None, limit: int = 10) -> list[dict[str, Any]]:
    """Return only verified historical decision outcomes for advisory context and future evaluation."""
    db = session_factory()
    try:
        stmt = (
            select(RecoveryDecisionRecord)
            .where(RecoveryDecisionRecord.outcome_verified.is_(True))
            .order_by(RecoveryDecisionRecord.updated_at.desc())
            .limit(limit)
        )
        if affected_service:
            stmt = stmt.where(RecoveryDecisionRecord.target_service == affected_service)
        rows = db.scalars(stmt).all()
        return [
            {
                "decision_id": r.id,
                "target_service": r.target_service,
                "diagnosed_root_cause": r.diagnosed_root_cause,
                "recommended_action": r.recommended_action,
                "recommender_source": r.recommender_source,
                "app_verification_status": r.app_verification_status,
            }
            for r in rows
        ]
    finally:
        db.close()


def collect_incident_evidence(
    incident_id: int,
    session_factory,
    k8s_client=None,
    prometheus_url: str | None = None,
    logs: list[str] | None = None,
    metrics_override: dict[str, Any] | None = None,
    k8s_state_override: dict[str, Any] | None = None,
    app_signals_override: dict[str, Any] | None = None,
    cooldown_seconds: int = 60,
    max_retries: int = 3,
) -> OperationalEvidence:
    db = session_factory()
    try:
        incident = db.get(IncidentRecord, incident_id)
        if incident is None:
            raise ValueError(f"Incident {incident_id} not found")

        svc = incident.affected_service
        prom_url = (prometheus_url or os.getenv("PROMETHEUS_URL", "http://prometheus:9090")).rstrip("/")

        metrics = (
            dict(metrics_override)
            if metrics_override is not None
            else _collect_prometheus_metrics(svc, prom_url)
        )
        k8s_state = (
            dict(k8s_state_override)
            if k8s_state_override is not None
            else _collect_k8s_state(svc, k8s_client)
        )
        app_signals = (
            dict(app_signals_override)
            if app_signals_override is not None
            else _collect_app_signals(db)
        )

        # Strip any simulator metadata from incident description.
        raw_desc = incident.description or ""
        try:
            parsed = json.loads(raw_desc)
            if isinstance(parsed, dict) and parsed.get("simulated"):
                raw_desc = "Service degradation reported by monitoring."
        except ValueError:
            pass

        window_cutoff = datetime.now(timezone.utc) - timedelta(
            seconds=max(cooldown_seconds * max(max_retries, 1), 300)
        )
        histories = db.scalars(
            select(RecoveryHistory)
            .join(IncidentRecord, RecoveryHistory.incident_id == IncidentRecord.id)
            .where(
                IncidentRecord.affected_service == svc,
                RecoveryHistory.started_at >= window_cutoff,
            )
            .order_by(RecoveryHistory.started_at.desc())
            .limit(10)
        ).all()

        recent_history = [
            {
                "action": h.recovery_action,
                "attempt_number": h.attempt_number,
                "outcome": h.outcome,
                "verification_status": h.verification_status,
                "started_at": h.started_at.isoformat() if h.started_at else None,
            }
            for h in histories
        ]

        verified_rows = db.scalars(
            select(RecoveryDecisionRecord)
            .where(
                RecoveryDecisionRecord.target_service == svc,
                RecoveryDecisionRecord.outcome_verified.is_(True),
            )
            .order_by(RecoveryDecisionRecord.updated_at.desc())
            .limit(5)
        ).all()
        verified_outcomes = [
            {
                "diagnosed_root_cause": r.diagnosed_root_cause,
                "recommended_action": r.recommended_action,
                "app_verification_status": r.app_verification_status,
            }
            for r in verified_rows
        ]

        return OperationalEvidence(
            incident_id=incident.id,
            affected_service=svc,
            severity=sanitize_text(incident.severity, 20),
            incident_status=sanitize_text(incident.status, 30),
            failure_signal=normalize_failure_signal(incident.failure_type),
            description=sanitize_text(raw_desc, 300),
            metrics=metrics,
            k8s_state=k8s_state,
            app_signals=app_signals,
            recent_logs=sanitize_log_lines(logs),
            recent_recovery_history=recent_history,
            verified_outcomes=verified_outcomes,
            collected_at=datetime.now(timezone.utc).isoformat(),
        )
    finally:
        db.close()

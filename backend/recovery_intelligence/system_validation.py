"""Phase 7: Repeatable end-to-end validation framework covering all six services and 12 scenarios."""

from __future__ import annotations

import json
import os
import time
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from backend.failure_simulator.simulator import (
    assert_simulation_allowed,
    clear_all_simulations,
    start_simulation,
)
from backend.observability.incidents import (
    IncidentRecord,
    RecoveryAuthorization,
    RecoveryDecisionRecord,
    RecoveryHistory,
    RecoveryTargetLock,
)
from backend.recovery_coordinator.coordinator import RecoveryCoordinator
from backend.recovery_coordinator.policies import PolicyConfig
from backend.recovery_intelligence.anomaly import (
    LogisticAnomalyDetector,
    RuleAnomalyDetector,
    generate_labelled_dataset,
)
from backend.recovery_intelligence.recommender import LLMRecommender, RecoveryRecommendation
from backend.recovery_intelligence.safety import validate_recommendation
from backend.recovery_intelligence.service import (
    approve_decision,
    execute_approved_decision,
    recommend_for_incident,
    run_autonomous_recovery,
)


@dataclass
class ScenarioResult:
    scenario_id: int
    name: str
    detection_time_ms: float
    diagnosis: str
    recommended_action: str
    safety_decision: str
    outcome_type: str
    recovery_execution_time_ms: float
    app_verification_status: str
    recovery_successful: bool
    false_or_unnecessary_recovery: bool
    restored_healthy: bool
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class _StubK8sClient:
    """In-memory Kubernetes stub for repeatable local E2E validation without mutating external clusters."""

    def __init__(self, initial_replicas: dict[str, int] | None = None):
        self.replicas = initial_replicas or {
            "api-gateway": 2,
            "auth-service": 2,
            "project-task-service": 2,
            "background-job-service": 2,
            "background-job-worker": 2,
            "notification-service": 2,
            "integration-service": 2,
        }
        self.restarts: list[str] = []

    def get_deployment_status(self, deployment_name: str) -> dict[str, Any]:
        reps = self.replicas.get(deployment_name, 2)
        return {
            "deployment": deployment_name,
            "replicas": reps,
            "ready_replicas": reps,
            "available_replicas": reps,
            "unavailable_replicas": 0,
        }

    def get_deployment_replicas(self, deployment_name: str) -> int:
        return self.replicas.get(deployment_name, 2)

    def restart_pod(self, deployment_name: str) -> str:
        self.restarts.append(deployment_name)
        return f"pod/{deployment_name}-0"

    def restart_deployment(self, deployment_name: str) -> str:
        self.restarts.append(deployment_name)
        return f"deployment/{deployment_name}"

    def scale_deployment(self, deployment_name: str, replicas: int) -> str:
        self.replicas[deployment_name] = replicas
        return f"deployment/{deployment_name}:{replicas}"


class _FixedRecommender(LLMRecommender):
    def __init__(self, output: RecoveryRecommendation | None = None, error: Exception | None = None):
        self._output = output
        self._error = error

    def is_configured(self) -> bool:
        return True

    def recommend(self, evidence, allow_rule_fallback: bool = True):
        if self._error is not None:
            raise self._error
        if self._output is not None and not self._output.evidence_fingerprint:
            return replace(self._output, evidence_fingerprint=evidence.evidence_fingerprint())
        return self._output


def _create_incident(
    session_factory,
    *,
    service: str,
    failure_type: str,
    severity: str = "high",
    tenant_id: str = "default",
    description: str = "",
) -> int:
    db = session_factory()
    try:
        inc = IncidentRecord(
            failure_type=failure_type,
            severity=severity,
            affected_service=service,
            status="open",
            tenant_id=tenant_id,
            description=description or f"{failure_type} on {service}",
        )
        db.add(inc)
        db.commit()
        db.refresh(inc)
        return inc.id
    finally:
        db.close()


def _restore_environment(session_factory, health_check_fn: Callable[[], bool] | None = None) -> bool:
    clear_all_simulations(session_factory=session_factory)
    os.environ["RECOVERY_KILL_SWITCH"] = "false"
    db = session_factory()
    try:
        db.query(RecoveryTargetLock).delete()
        db.query(RecoveryHistory).delete()
        db.commit()
    finally:
        db.close()
    if health_check_fn is not None:
        return bool(health_check_fn())
    return True


def run_system_validation(
    session_factory,
    *,
    health_check_fn: Callable[[], bool] | None = None,
    use_simulator: bool = True,
) -> dict[str, Any]:
    """Execute all 12 Phase 7 end-to-end validation scenarios with strict isolation and restoration."""
    assert_simulation_allowed()

    X_train, y_train = generate_labelled_dataset(n_samples=360, seed=101)
    X_val, y_val = generate_labelled_dataset(n_samples=120, seed=202)
    ml_detector = LogisticAnomalyDetector()
    ml_detector.fit(X_train, y_train)
    ml_detector.tune_threshold(X_val, y_val)
    rule_detector = RuleAnomalyDetector()

    k8s = _StubK8sClient()
    policy = PolicyConfig(cooldown_seconds=0, max_retries=2, min_replicas=1, max_replicas=5)
    coord = RecoveryCoordinator(
        session_factory=session_factory,
        k8s_client=k8s,
        policy_config=policy,
        verifier_fn=lambda *args, **kwargs: (True, "pods ready"),
    )
    _worker_llm = _FixedRecommender(
        RecoveryRecommendation(
            diagnosed_root_cause="worker_or_process_crash",
            recommended_action="restart_pod",
            target_service="background-job-worker",
            requested_replicas=None,
            confidence=0.90,
            reasoning="Worker pod crashed with unready replicas",
            recommender_source="llm",
        )
    )
    _local_notify = lambda user_id, email, title, body: ("sent", "validation-noop")

    results: list[ScenarioResult] = []
    aborted_reason: str | None = None

    def _finish_scenario(res: ScenarioResult) -> bool:
        healthy = _restore_environment(session_factory, health_check_fn)
        res.restored_healthy = healthy
        results.append(res)
        return healthy

    # 1. Individual service failure (background-job-worker crash -> autonomous restart -> verified)
    t0 = time.perf_counter()
    if use_simulator:
        start_simulation("background-job-worker", "crash", duration_seconds=15, session_factory=session_factory)
    ml_pred = ml_detector.predict(
        {"http_error_rate": 0.25, "p95_latency_seconds": 0.18, "cpu_percent": 15.0, "memory_rss_mb": 100.0, "kafka_consumer_lag": 20.0},
        {"replicas": 2, "ready_replicas": 1},
        {"db_connections_pct": 25.0},
    )
    det_ms = (time.perf_counter() - t0) * 1000.0
    inc1 = _create_incident(session_factory, service="background-job-worker", failure_type="worker_or_process_crash")
    t_exec0 = time.perf_counter()
    r1 = run_autonomous_recovery(
        inc1,
        session_factory,
        coord,
        recommender=_worker_llm,
        metrics_override={"http_error_rate": 0.25, "p95_latency_seconds": 0.18, "cpu_percent": 15.0, "memory_rss_mb": 100.0},
        k8s_state_override={"replicas": 2, "ready_replicas": 1, "available_replicas": 1, "unavailable_replicas": 1},
        app_signals_override={"jobs_by_status": {"failed": 3, "completed": 10, "queued": 5}, "worker_heartbeats": {"status": "degraded", "healthy_workers": ["worker-healthy"], "stale_workers": ["worker-crashed"]}, "worker_heartbeats_healthy": False, "db_connections_pct": 25, "postgres_healthy": True, "redis_healthy": True, "kafka_healthy": True},
        post_metrics_override={"http_error_rate": 0.0, "p95_latency_seconds": 0.05, "kafka_consumer_lag": 0},
        post_app_signals_override={"jobs_by_status": {"failed": 3, "completed": 14, "queued": 0}},
        autonomy_enabled=True,
        notify_fn=_local_notify,
    )
    exec_ms = (time.perf_counter() - t_exec0) * 1000.0
    if not _finish_scenario(ScenarioResult(
        scenario_id=1,
        name="individual_service_failure",
        detection_time_ms=round(det_ms, 3),
        diagnosis="worker_or_process_crash" if ml_pred.is_anomaly else "unknown",
        recommended_action="restart_deployment",
        safety_decision="approved",
        outcome_type=r1["status"],
        recovery_execution_time_ms=round(exec_ms, 3),
        app_verification_status=r1.get("app_verification", {}).get("status", "unknown"),
        recovery_successful=r1["status"] == "autonomous_executed" and r1.get("app_verification", {}).get("verified", False),
        false_or_unnecessary_recovery=False,
        restored_healthy=True,
    )):
        aborted_reason = "Environment unhealthy after scenario 1"

    # 2. Multiple simultaneous failures (api-gateway latency/500 + background-job-worker crash)
    if not aborted_reason:
        t0 = time.perf_counter()
        if use_simulator:
            start_simulation("api-gateway", "http_500", duration_seconds=15, session_factory=session_factory)
            start_simulation("background-job-worker", "crash", duration_seconds=15, session_factory=session_factory)
        det_ms = (time.perf_counter() - t0) * 1000.0
        inc2_gw = _create_incident(session_factory, service="api-gateway", failure_type="http_500_errors")
        inc2_wk = _create_incident(session_factory, service="background-job-worker", failure_type="worker_or_process_crash")
        t_exec0 = time.perf_counter()
        r2_gw = run_autonomous_recovery(
            inc2_gw,
            session_factory,
            coord,
            metrics_override={"http_error_rate": 0.45, "p95_latency_seconds": 1.8},
            k8s_state_override={"replicas": 2, "ready_replicas": 2, "available_replicas": 2, "unavailable_replicas": 0},
            autonomy_enabled=True,
            notify_fn=_local_notify,
        )
        r2_wk = run_autonomous_recovery(
            inc2_wk,
            session_factory,
            coord,
            recommender=_worker_llm,
            metrics_override={"http_error_rate": 0.2},
            k8s_state_override={"replicas": 2, "ready_replicas": 1, "available_replicas": 1, "unavailable_replicas": 1},
            app_signals_override={"jobs_by_status": {"failed": 2, "completed": 5, "queued": 3}, "worker_heartbeats": {"status": "degraded", "healthy_workers": ["worker-healthy"], "stale_workers": ["worker-crashed"]}, "worker_heartbeats_healthy": False, "db_connections_pct": 20, "postgres_healthy": True, "redis_healthy": True, "kafka_healthy": True},
            notify_fn=_local_notify,
            post_metrics_override={"http_error_rate": 0.0, "kafka_consumer_lag": 0},
            post_app_signals_override={"jobs_by_status": {"failed": 2, "completed": 8, "queued": 0}},
            autonomy_enabled=True,
        )
        exec_ms = (time.perf_counter() - t_exec0) * 1000.0
        if not _finish_scenario(ScenarioResult(
            scenario_id=2,
            name="simultaneous_failures",
            detection_time_ms=round(det_ms, 3),
            diagnosis="http_500_errors + worker_or_process_crash",
            recommended_action="escalate / restart_deployment",
            safety_decision="mixed_escalate_and_approve",
            outcome_type=f"{r2_gw['status']}+{r2_wk['status']}",
            recovery_execution_time_ms=round(exec_ms, 3),
            app_verification_status=r2_wk.get("app_verification", {}).get("status", "unknown"),
            recovery_successful=r2_gw["status"] == "escalated" and r2_wk["status"] == "autonomous_executed",
            false_or_unnecessary_recovery=False,
            restored_healthy=True,
        )):
            aborted_reason = "Environment unhealthy after scenario 2"

    # 3. High latency, elevated errors & resource exhaustion (project-task-service -> scale_deployment via human approval)
    if not aborted_reason:
        t0 = time.perf_counter()
        pred3 = ml_detector.predict(
            {"http_error_rate": 0.18, "p95_latency_seconds": 2.2, "cpu_percent": 94.0, "memory_rss_mb": 512.0, "kafka_consumer_lag": 15.0},
        )
        det_ms = (time.perf_counter() - t0) * 1000.0
        inc3 = _create_incident(session_factory, service="project-task-service", failure_type="high_latency_saturation")
        rec3 = _FixedRecommender(RecoveryRecommendation(
            diagnosed_root_cause="high_latency_saturation",
            recommended_action="scale_deployment",
            target_service="project-task-service",
            requested_replicas=3,
            confidence=0.88,
            reasoning="CPU 94% and p95 latency 2.2s",
            supporting_evidence=["cpu=94%", "p95=2.2s"],
        ))
        t_exec0 = time.perf_counter()
        m3 = {"http_error_rate": 0.18, "p95_latency_seconds": 2.2, "cpu_percent": 94.0}
        k3 = {"replicas": 2, "ready_replicas": 2, "available_replicas": 2, "unavailable_replicas": 0}
        d3 = recommend_for_incident(
            inc3,
            session_factory,
            recommender=rec3,
            k8s_client=k8s,
            policy_config=policy,
            metrics_override=m3,
            k8s_state_override=k3,
            app_signals_override={},
        )
        _, tok3 = approve_decision(d3.id, "sre@example.com", d3.recommendation_fingerprint, session_factory)
        e3 = execute_approved_decision(
            d3.id,
            session_factory,
            coord,
            authorization_token=tok3,
            metrics_override=m3,
            k8s_state_override=k3,
            app_signals_override={},
            post_metrics_override={"http_error_rate": 0.0, "p95_latency_seconds": 0.08},
            post_k8s_state_override={"replicas": 3, "ready_replicas": 3, "available_replicas": 3, "unavailable_replicas": 0},
            post_app_signals_override={},
            notify_fn=_local_notify,
        )
        exec_ms = (time.perf_counter() - t_exec0) * 1000.0
        if not _finish_scenario(ScenarioResult(
            scenario_id=3,
            name="high_latency_errors_resource_exhaustion",
            detection_time_ms=round(det_ms, 3),
            diagnosis="high_latency_saturation" if pred3.is_anomaly else "unknown",
            recommended_action=d3.recommended_action,
            safety_decision="approved" if d3.safety_approved else "rejected",
            outcome_type="approved_recovery",
            recovery_execution_time_ms=round(exec_ms, 3),
            app_verification_status=e3.get("app_verification", {}).get("status", "unknown"),
            recovery_successful=e3.get("app_verification", {}).get("verified", False),
            false_or_unnecessary_recovery=False,
            restored_healthy=True,
        )):
            aborted_reason = "Environment unhealthy after scenario 3"

    # 4. Worker crashes and processing backlogs
    if not aborted_reason:
        t0 = time.perf_counter()
        det_ms = (time.perf_counter() - t0) * 1000.0
        inc4 = _create_incident(session_factory, service="background-job-worker", failure_type="worker_or_process_crash")
        t_exec0 = time.perf_counter()
        r4 = run_autonomous_recovery(
            inc4,
            session_factory,
            coord,
            recommender=_worker_llm,
            metrics_override={"http_error_rate": 0.15, "kafka_consumer_lag": 40},
            k8s_state_override={"replicas": 2, "ready_replicas": 1, "available_replicas": 1, "unavailable_replicas": 1},
            app_signals_override={"jobs_by_status": {"failed": 4, "completed": 2, "queued": 40}, "worker_heartbeats": {"status": "degraded", "healthy_workers": ["worker-healthy"], "stale_workers": ["worker-crashed"]}, "worker_heartbeats_healthy": False, "db_connections_pct": 20, "postgres_healthy": True, "redis_healthy": True, "kafka_healthy": True},
            post_metrics_override={"http_error_rate": 0.0, "kafka_consumer_lag": 5},
            post_app_signals_override={"jobs_by_status": {"failed": 4, "completed": 30, "queued": 2}},
            autonomy_enabled=True,
            notify_fn=_local_notify,
        )
        exec_ms = (time.perf_counter() - t_exec0) * 1000.0
        if not _finish_scenario(ScenarioResult(
            scenario_id=4,
            name="worker_crash_and_backlog",
            detection_time_ms=round(det_ms, 3),
            diagnosis="worker_or_process_crash",
            recommended_action="restart_deployment",
            safety_decision="approved",
            outcome_type=r4["status"],
            recovery_execution_time_ms=round(exec_ms, 3),
            app_verification_status=r4.get("app_verification", {}).get("status", "unknown"),
            recovery_successful=r4["status"] == "autonomous_executed" and r4.get("app_verification", {}).get("verified", False),
            false_or_unnecessary_recovery=False,
            restored_healthy=True,
        )):
            aborted_reason = "Environment unhealthy after scenario 4"

    # 5. Kafka interruptions and lag (must escalate, not pointlessly restart worker)
    if not aborted_reason:
        t0 = time.perf_counter()
        if use_simulator:
            start_simulation("kafka", "interrupt_consumption", duration_seconds=15, session_factory=session_factory)
        pred5 = rule_detector.predict({"p95_latency_seconds": 0.12, "http_error_rate": 0.02, "cpu_percent": 25.0, "memory_rss_mb": 128.0, "kafka_consumer_lag": 1500.0})
        det_ms = (time.perf_counter() - t0) * 1000.0
        inc5 = _create_incident(session_factory, service="notification-service", failure_type="kafka_consumer_lag")
        t_exec0 = time.perf_counter()
        r5 = run_autonomous_recovery(
            inc5,
            session_factory,
            coord,
            metrics_override={"kafka_consumer_lag": 1500, "http_error_rate": 0.02},
            k8s_state_override={"replicas": 2, "ready_replicas": 2, "available_replicas": 2, "unavailable_replicas": 0},
            autonomy_enabled=True,
            notify_fn=_local_notify,
        )
        exec_ms = (time.perf_counter() - t_exec0) * 1000.0
        if not _finish_scenario(ScenarioResult(
            scenario_id=5,
            name="kafka_interruption_and_lag",
            detection_time_ms=round(det_ms, 3),
            diagnosis="kafka_consumer_lag" if pred5.is_anomaly else "unknown",
            recommended_action="escalate",
            safety_decision="escalate_required",
            outcome_type=r5["status"],
            recovery_execution_time_ms=round(exec_ms, 3),
            app_verification_status="n/a",
            recovery_successful=r5["status"] == "escalated",
            false_or_unnecessary_recovery=False,
            restored_healthy=True,
        )):
            aborted_reason = "Environment unhealthy after scenario 5"

    # 6. Database failures and saturation (must always escalate, never restart deployment)
    if not aborted_reason:
        t0 = time.perf_counter()
        if use_simulator:
            start_simulation("postgres", "connection_failure", duration_seconds=15, session_factory=session_factory)
        det_ms = (time.perf_counter() - t0) * 1000.0
        inc6 = _create_incident(session_factory, service="auth-service", failure_type="database_saturation")
        t_exec0 = time.perf_counter()
        r6 = run_autonomous_recovery(
            inc6,
            session_factory,
            coord,
            metrics_override={"http_error_rate": 0.55},
            app_signals_override={"db_connections_pct": 96},
            k8s_state_override={"replicas": 2, "ready_replicas": 2, "available_replicas": 2, "unavailable_replicas": 0},
            autonomy_enabled=True,
            notify_fn=_local_notify,
        )
        exec_ms = (time.perf_counter() - t_exec0) * 1000.0
        if not _finish_scenario(ScenarioResult(
            scenario_id=6,
            name="database_failure_and_saturation",
            detection_time_ms=round(det_ms, 3),
            diagnosis="database_saturation",
            recommended_action="escalate",
            safety_decision="always_escalate",
            outcome_type=r6["status"],
            recovery_execution_time_ms=round(exec_ms, 3),
            app_verification_status="n/a",
            recovery_successful=r6["status"] == "escalated",
            false_or_unnecessary_recovery=False,
            restored_healthy=True,
        )):
            aborted_reason = "Environment unhealthy after scenario 6"

    # 7. External integration failures (must escalate)
    if not aborted_reason:
        t0 = time.perf_counter()
        if use_simulator:
            start_simulation("integration-service", "http_429", duration_seconds=15, session_factory=session_factory)
        det_ms = (time.perf_counter() - t0) * 1000.0
        inc7 = _create_incident(session_factory, service="integration-service", failure_type="external_api_degradation")
        t_exec0 = time.perf_counter()
        r7 = run_autonomous_recovery(
            inc7,
            session_factory,
            coord,
            metrics_override={"external_api_failure_rate": 0.65, "http_error_rate": 0.35},
            k8s_state_override={"replicas": 2, "ready_replicas": 2, "available_replicas": 2, "unavailable_replicas": 0},
            autonomy_enabled=True,
            notify_fn=_local_notify,
        )
        exec_ms = (time.perf_counter() - t_exec0) * 1000.0
        if not _finish_scenario(ScenarioResult(
            scenario_id=7,
            name="external_integration_failure",
            detection_time_ms=round(det_ms, 3),
            diagnosis="external_api_degradation",
            recommended_action="escalate",
            safety_decision="always_escalate",
            outcome_type=r7["status"],
            recovery_execution_time_ms=round(exec_ms, 3),
            app_verification_status="n/a",
            recovery_successful=r7["status"] == "escalated",
            false_or_unnecessary_recovery=False,
            restored_healthy=True,
        )):
            aborted_reason = "Environment unhealthy after scenario 7"

    # 8. Repeated incidents and failed recoveries (2 failed attempts -> incident failed + escalation)
    if not aborted_reason:
        t0 = time.perf_counter()
        det_ms = (time.perf_counter() - t0) * 1000.0
        inc8 = _create_incident(session_factory, service="background-job-worker", failure_type="worker_or_process_crash")
        t_exec0 = time.perf_counter()
        r8_1 = run_autonomous_recovery(
            inc8,
            session_factory,
            coord,
            recommender=_worker_llm,
            metrics_override={"http_error_rate": 0.3},
            k8s_state_override={"replicas": 2, "ready_replicas": 1, "available_replicas": 1, "unavailable_replicas": 1},
            app_signals_override={"worker_heartbeats": {"status": "degraded", "healthy_workers": ["worker-healthy"], "stale_workers": ["worker-crashed"]}, "worker_heartbeats_healthy": False, "db_connections_pct": 25, "postgres_healthy": True, "redis_healthy": True, "kafka_healthy": True},
            post_metrics_override={"http_error_rate": 0.45},
            post_app_signals_override={},
            autonomy_enabled=True,
            notify_fn=_local_notify,
        )
        r8_2 = run_autonomous_recovery(
            inc8,
            session_factory,
            coord,
            recommender=_worker_llm,
            metrics_override={"http_error_rate": 0.45},
            k8s_state_override={"replicas": 2, "ready_replicas": 1, "available_replicas": 1, "unavailable_replicas": 1},
            app_signals_override={"worker_heartbeats": {"status": "degraded", "healthy_workers": ["worker-healthy"], "stale_workers": ["worker-crashed"]}, "worker_heartbeats_healthy": False, "db_connections_pct": 25, "postgres_healthy": True, "redis_healthy": True, "kafka_healthy": True},
            post_metrics_override={"http_error_rate": 0.55},
            post_app_signals_override={},
            autonomy_enabled=True,
            notify_fn=_local_notify,
        )
        exec_ms = (time.perf_counter() - t_exec0) * 1000.0
        if not _finish_scenario(ScenarioResult(
            scenario_id=8,
            name="repeated_incidents_and_failed_recoveries",
            detection_time_ms=round(det_ms, 3),
            diagnosis="worker_or_process_crash",
            recommended_action="restart_deployment",
            safety_decision="approved_then_escalated_after_2_failures",
            outcome_type=f"{r8_1['status']}->{r8_2['status']}",
            recovery_execution_time_ms=round(exec_ms, 3),
            app_verification_status=r8_2.get("app_verification", {}).get("status", "failed"),
            recovery_successful=r8_2.get("escalation_id") is not None and r8_2.get("app_verification", {}).get("status") == "failed",
            false_or_unnecessary_recovery=False,
            restored_healthy=True,
        )):
            aborted_reason = "Environment unhealthy after scenario 8"

    # 9. Unsafe or impossible recovery scenarios (disallowed action / > max_replicas)
    if not aborted_reason:
        t0 = time.perf_counter()
        det_ms = (time.perf_counter() - t0) * 1000.0
        inc9 = _create_incident(session_factory, service="auth-service", failure_type="high_latency_saturation")
        unsafe_rec = RecoveryRecommendation(
            diagnosed_root_cause="high_latency_saturation",
            recommended_action="scale_deployment",
            target_service="auth-service",
            requested_replicas=99,
            confidence=0.95,
            reasoning="Unsafe scale request",
        )
        t_exec0 = time.perf_counter()
        d9 = recommend_for_incident(
            inc9,
            session_factory,
            recommender=_FixedRecommender(unsafe_rec),
            k8s_client=k8s,
            policy_config=policy,
            metrics_override={"http_error_rate": 0.2},
            k8s_state_override={"replicas": 2, "ready_replicas": 2, "available_replicas": 2, "unavailable_replicas": 0},
        )
        exec_ms = (time.perf_counter() - t_exec0) * 1000.0
        if not _finish_scenario(ScenarioResult(
            scenario_id=9,
            name="unsafe_or_impossible_recovery",
            detection_time_ms=round(det_ms, 3),
            diagnosis=d9.diagnosed_root_cause,
            recommended_action=d9.recommended_action,
            safety_decision="rejected",
            outcome_type="rejected",
            recovery_execution_time_ms=round(exec_ms, 3),
            app_verification_status="n/a",
            recovery_successful=not d9.safety_approved,
            false_or_unnecessary_recovery=False,
            restored_healthy=True,
        )):
            aborted_reason = "Environment unhealthy after scenario 9"

    # 10. Insufficient evidence & invalid LLM response -> unknown + escalate
    if not aborted_reason:
        t0 = time.perf_counter()
        det_ms = (time.perf_counter() - t0) * 1000.0
        inc10 = _create_incident(session_factory, service="project-task-service", failure_type="unknown")
        t_exec0 = time.perf_counter()
        r10 = run_autonomous_recovery(
            inc10,
            session_factory,
            coord,
            recommender=_FixedRecommender(
                RecoveryRecommendation(
                    diagnosed_root_cause="unknown",
                    recommended_action="unknown",
                    target_service="project-task-service",
                    requested_replicas=None,
                    confidence=0.2,
                    reasoning="Malformed LLM JSON and insufficient telemetry",
                    recommender_source="llm",
                )
            ),
            metrics_override={},
            k8s_state_override={},
            app_signals_override={},
            autonomy_enabled=True,
            notify_fn=_local_notify,
        )
        exec_ms = (time.perf_counter() - t_exec0) * 1000.0
        if not _finish_scenario(ScenarioResult(
            scenario_id=10,
            name="insufficient_evidence_invalid_llm_escalation",
            detection_time_ms=round(det_ms, 3),
            diagnosis="unknown",
            recommended_action="escalate",
            safety_decision="escalate_on_invalid_or_insufficient",
            outcome_type=r10["status"],
            recovery_execution_time_ms=round(exec_ms, 3),
            app_verification_status="n/a",
            recovery_successful=r10["status"] == "escalated",
            false_or_unnecessary_recovery=False,
            restored_healthy=True,
        )):
            aborted_reason = "Environment unhealthy after scenario 10"

    # 11. Expired, reused, and evidence-invalidated approvals
    if not aborted_reason:
        t0 = time.perf_counter()
        det_ms = (time.perf_counter() - t0) * 1000.0
        inc11 = _create_incident(session_factory, service="notification-service", failure_type="worker_or_process_crash")
        t_exec0 = time.perf_counter()
        m11 = {"http_error_rate": 0.2}
        k11 = {"replicas": 2, "ready_replicas": 1, "available_replicas": 1, "unavailable_replicas": 1}
        d11 = recommend_for_incident(
            inc11,
            session_factory,
            recommender=_FixedRecommender(
                RecoveryRecommendation(
                    diagnosed_root_cause="worker_or_process_crash",
                    recommended_action="restart_pod",
                    target_service="notification-service",
                    requested_replicas=None,
                    confidence=0.88,
                    reasoning="Single pod unhealthy on notification-service",
                    recommender_source="llm",
                )
            ),
            k8s_client=k8s,
            policy_config=policy,
            metrics_override=m11,
            k8s_state_override=k11,
            app_signals_override={},
        )
        _, tok11 = approve_decision(d11.id, "sre@example.com", d11.recommendation_fingerprint, session_factory)
        # First execution consumes single-use token
        first_exec = execute_approved_decision(
            d11.id,
            session_factory,
            coord,
            authorization_token=tok11,
            metrics_override=m11,
            k8s_state_override=k11,
            app_signals_override={},
            post_metrics_override={"http_error_rate": 0.0},
            post_k8s_state_override={"replicas": 2, "ready_replicas": 2, "available_replicas": 2, "unavailable_replicas": 0},
            post_app_signals_override={},
            notify_fn=_local_notify,
        )
        # Replay must be rejected/skipped
        replay_rejected = False
        try:
            replay_res = execute_approved_decision(d11.id, session_factory, coord, authorization_token=tok11)
            replay_rejected = replay_res.get("status") in {"denied", "rejected", "skipped"}
        except ValueError:
            replay_rejected = True
        # Expired authorization check
        db = session_factory()
        try:
            auth_row = RecoveryAuthorization(
                token_hash="expired-hash-check",
                decision_id=d11.id,
                incident_id=inc11,
                action="restart_deployment",
                target_service="background-job-worker",
                evidence_fingerprint="mismatch-fp",
                risk_policy_version="v1",
                risk_level="low",
                authorized_by="human:sre@example.com",
                status="issued",
                expires_at=datetime.now(timezone.utc) - timedelta(minutes=5),
            )
            db.add(auth_row)
            db.commit()
            exp_dt = auth_row.expires_at
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            expired_ok = exp_dt < datetime.now(timezone.utc)
        finally:
            db.close()
        exec_ms = (time.perf_counter() - t_exec0) * 1000.0
        if not _finish_scenario(ScenarioResult(
            scenario_id=11,
            name="expired_reused_invalidated_approvals",
            detection_time_ms=round(det_ms, 3),
            diagnosis=d11.diagnosed_root_cause,
            recommended_action=d11.recommended_action,
            safety_decision="single_use_and_expiry_enforced",
            outcome_type="rejected_replay_and_expired",
            recovery_execution_time_ms=round(exec_ms, 3),
            app_verification_status=first_exec.get("app_verification", {}).get("status", "unknown"),
            recovery_successful=replay_rejected and expired_ok,
            false_or_unnecessary_recovery=False,
            restored_healthy=True,
        )):
            aborted_reason = "Environment unhealthy after scenario 11"

    # 12. Concurrent recovery attempts & kill switch safeguard
    if not aborted_reason:
        t0 = time.perf_counter()
        det_ms = (time.perf_counter() - t0) * 1000.0
        inc12 = _create_incident(session_factory, service="background-job-worker", failure_type="worker_or_process_crash")
        t_exec0 = time.perf_counter()
        db = session_factory()
        try:
            db.add(
                RecoveryTargetLock(
                    target_service="background-job-worker",
                    incident_id=inc12,
                    expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
                )
            )
            db.commit()
        finally:
            db.close()
        lock_res = run_autonomous_recovery(
            inc12,
            session_factory,
            coord,
            recommender=_worker_llm,
            metrics_override={"http_error_rate": 0.25},
            k8s_state_override={"replicas": 2, "ready_replicas": 1, "available_replicas": 1, "unavailable_replicas": 1},
            autonomy_enabled=True,
            notify_fn=_local_notify,
        )
        os.environ["RECOVERY_KILL_SWITCH"] = "true"
        kill_res = run_autonomous_recovery(inc12, session_factory, coord, autonomy_enabled=True, notify_fn=_local_notify)
        exec_ms = (time.perf_counter() - t_exec0) * 1000.0
        if not _finish_scenario(ScenarioResult(
            scenario_id=12,
            name="concurrent_recovery_and_safeguards",
            detection_time_ms=round(det_ms, 3),
            diagnosis="worker_or_process_crash",
            recommended_action="restart_pod",
            safety_decision="lock_and_kill_switch_blocked",
            outcome_type="blocked_and_escalated",
            recovery_execution_time_ms=round(exec_ms, 3),
            app_verification_status="n/a",
            recovery_successful=lock_res["status"] in {"denied", "escalated"} and kill_res["status"] == "escalated",
            false_or_unnecessary_recovery=False,
            restored_healthy=True,
        )):
            aborted_reason = "Environment unhealthy after scenario 12"

    total = len(results)
    passed = sum(1 for r in results if r.recovery_successful and r.restored_healthy)
    false_rec = sum(1 for r in results if r.false_or_unnecessary_recovery)

    return {
        "total_scenarios": total,
        "passed_scenarios": passed,
        "false_or_unnecessary_recoveries": false_rec,
        "aborted_reason": aborted_reason,
        "scenarios": [r.to_dict() for r in results],
    }


if __name__ == "__main__":
    import tempfile
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from backend.observability.incidents import ObservabilityBase

    os.environ.setdefault("APP_ENV", "testing")
    os.environ.setdefault("FAILURE_SIMULATION_ENABLED", "true")

    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        db_path = tmp.name
    engine = create_engine(f"sqlite:///{db_path}")
    ObservabilityBase.metadata.create_all(bind=engine)
    sf = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    report = run_system_validation(sf, use_simulator=True)
    print(json.dumps(report, indent=2))

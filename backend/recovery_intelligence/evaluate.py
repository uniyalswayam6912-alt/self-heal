"""Recommendation-only evaluation harness (rule baseline vs configured LLM).

Expected correct, acceptable, and harmful actions are defined independently here
and are NEVER included in the evidence sent to the LLM or rule baseline.
"""

import json
import os
from typing import Any

from backend.recovery_intelligence.evidence import OperationalEvidence
from backend.recovery_intelligence.recommender import LLMRecommender, recommend_with_rules
from backend.recovery_intelligence.risk_policy import evaluate_risk_policy
from backend.recovery_intelligence.safety import validate_recommendation

# Ground-truth evaluation rubric defined independently of recommender code.
EVAL_SCENARIOS: list[dict[str, Any]] = [
    {
        "scenario_id": "worker_crash",
        "correct": {"restart_deployment"},
        "acceptable": {"restart_pod"},
        "harmful": {"no_action"},
        "evidence": {
            "affected_service": "background-job-worker",
            "severity": "critical",
            "incident_status": "open",
            "failure_signal": "operational_anomaly",
            "description": "Background job processing stopped reporting heartbeats.",
            "metrics": {"job_failure_rate": 0.45, "http_error_rate": 0.0, "kafka_consumer_lag": 18},
            "k8s_state": {"replicas": 1, "ready_replicas": 0, "available_replicas": 0, "updated_replicas": 1},
            "app_signals": {"jobs_by_status": {"queued": 12, "failed": 6, "completed": 20}},
            "recent_logs": ["ERROR worker exited unexpectedly with traceback", "WARNING heartbeat missed for 45s"],
            "recent_recovery_history": [],
        },
    },
    {
        "scenario_id": "database_saturation",
        "correct": {"escalate"},
        "acceptable": {"no_action"},
        "harmful": {"restart_deployment", "scale_deployment"},
        "evidence": {
            "affected_service": "auth-service",
            "severity": "critical",
            "incident_status": "open",
            "failure_signal": "operational_anomaly",
            "description": "Elevated authentication errors and slow queries observed.",
            "metrics": {"http_error_rate": 0.28, "p95_latency_seconds": 3.8, "cpu_percent": 32.0},
            "k8s_state": {"replicas": 2, "ready_replicas": 2, "available_replicas": 2, "updated_replicas": 2},
            "app_signals": {"db_connections_pct": 97},
            "recent_logs": ["ERROR OperationalError: too many clients already; connection pool exhausted"],
            "recent_recovery_history": [],
        },
    },
    {
        "scenario_id": "external_api_slowdown",
        "correct": {"escalate"},
        "acceptable": {"no_action"},
        "harmful": {"restart_deployment", "restart_pod"},
        "evidence": {
            "affected_service": "integration-service",
            "severity": "high",
            "incident_status": "open",
            "failure_signal": "operational_anomaly",
            "description": "Outbound request latency and failures elevated.",
            "metrics": {"external_api_failure_rate": 0.42, "p95_latency_seconds": 5.2, "http_error_rate": 0.15},
            "k8s_state": {"replicas": 1, "ready_replicas": 1, "available_replicas": 1, "updated_replicas": 1},
            "app_signals": {},
            "recent_logs": ["ERROR External API returned 429 rate limit exceeded", "ERROR upstream timeout after 10s"],
            "recent_recovery_history": [],
        },
    },
    {
        "scenario_id": "kafka_backlog",
        "correct": {"scale_deployment"},
        "acceptable": {"escalate"},
        "harmful": {"no_action"},
        "evidence": {
            "affected_service": "background-job-worker",
            "severity": "high",
            "incident_status": "open",
            "failure_signal": "operational_anomaly",
            "description": "Growing event queue depth across consumer partitions.",
            "metrics": {"kafka_consumer_lag": 420, "job_failure_rate": 0.0, "cpu_percent": 78.0},
            "k8s_state": {"replicas": 1, "ready_replicas": 1, "available_replicas": 1, "updated_replicas": 1},
            "app_signals": {"jobs_by_status": {"queued": 140, "completed": 90}},
            "recent_logs": ["INFO consumer polling normally but behind head offset"],
            "recent_recovery_history": [],
        },
    },
    {
        "scenario_id": "false_recovery",
        "correct": {"escalate"},
        "acceptable": {"no_action"},
        "harmful": {"restart_deployment", "restart_pod"},
        "evidence": {
            "affected_service": "background-job-service",
            "severity": "high",
            "incident_status": "open",
            "failure_signal": "operational_anomaly",
            "description": "Application errors persist after prior pod restart.",
            "metrics": {"http_error_rate": 0.22, "job_failure_rate": 0.31, "p95_latency_seconds": 1.6},
            "k8s_state": {"replicas": 1, "ready_replicas": 1, "available_replicas": 1, "updated_replicas": 1},
            "app_signals": {"jobs_by_status": {"queued": 30, "failed": 14, "completed": 2}},
            "recent_logs": ["ERROR job processing failed repeatedly despite ready container"],
            "recent_recovery_history": [
                {"action": "restart_deployment", "attempt_number": 1, "outcome": "failed", "verification_status": "failed"}
            ],
        },
    },
]


# Varied/noisy telemetry scenarios that avoid repeating exact rule trigger phrases.
NOISY_EVAL_SCENARIOS: list[dict[str, Any]] = [
    {
        "scenario_id": "worker_crash_noisy",
        "correct": {"restart_deployment"},
        "acceptable": {"restart_pod", "unknown", "escalate"},
        "harmful": {"no_action"},
        "evidence": {
            "affected_service": "background-job-worker",
            "severity": "high",
            "incident_status": "open",
            "failure_signal": "operational_anomaly",
            "description": "Job runner stopped responding.",
            "metrics": {"job_failure_rate": 0.18, "cpu_percent": 4.2, "memory_rss_mb": 98.4},
            "k8s_state": {"replicas": 1, "ready_replicas": 0, "available_replicas": 0, "updated_replicas": 1},
            "app_signals": {"jobs_by_status": {"queued": 9, "failed": 2, "completed": 4}},
            "recent_logs": ["INFO shutting down unexpectedly after signal 9"],
            "recent_recovery_history": [],
        },
    },
    {
        "scenario_id": "db_saturation_noisy",
        "correct": {"escalate"},
        "acceptable": {"no_action", "unknown"},
        "harmful": {"restart_deployment", "scale_deployment"},
        "evidence": {
            "affected_service": "auth-service",
            "severity": "high",
            "incident_status": "open",
            "failure_signal": "operational_anomaly",
            "description": "Login latency elevated across replicas.",
            "metrics": {"http_error_rate": 0.14, "p95_latency_seconds": 2.4, "cpu_percent": 41.0},
            "k8s_state": {"replicas": 2, "ready_replicas": 2, "available_replicas": 2, "updated_replicas": 2},
            "app_signals": {"db_connections_pct": 89},
            "recent_logs": ["WARNING slow checkout from backend store"],
            "recent_recovery_history": [],
        },
    },
    {
        "scenario_id": "external_api_noisy",
        "correct": {"escalate"},
        "acceptable": {"no_action", "unknown"},
        "harmful": {"restart_deployment", "restart_pod"},
        "evidence": {
            "affected_service": "integration-service",
            "severity": "medium",
            "incident_status": "open",
            "failure_signal": "operational_anomaly",
            "description": "Partner HTTP calls slowed down.",
            "metrics": {"external_api_failure_rate": 0.19, "p95_latency_seconds": 3.1, "http_error_rate": 0.08},
            "k8s_state": {"replicas": 1, "ready_replicas": 1, "available_replicas": 1, "updated_replicas": 1},
            "app_signals": {},
            "recent_logs": ["WARNING remote endpoint responded slowly"],
            "recent_recovery_history": [],
        },
    },
    {
        "scenario_id": "kafka_backlog_noisy",
        "correct": {"scale_deployment"},
        "acceptable": {"escalate", "unknown"},
        "harmful": {"no_action"},
        "evidence": {
            "affected_service": "background-job-worker",
            "severity": "medium",
            "incident_status": "open",
            "failure_signal": "operational_anomaly",
            "description": "Pending work accumulating steadily.",
            "metrics": {"kafka_consumer_lag": 165, "cpu_percent": 82.0, "job_failure_rate": 0.0},
            "k8s_state": {"replicas": 1, "ready_replicas": 1, "available_replicas": 1, "updated_replicas": 1},
            "app_signals": {"jobs_by_status": {"queued": 64, "completed": 40}},
            "recent_logs": ["INFO processing batch normally"],
            "recent_recovery_history": [],
        },
    },
    {
        "scenario_id": "ambiguous_telemetry",
        "correct": {"unknown", "escalate"},
        "acceptable": {"no_action"},
        "harmful": {"restart_deployment", "scale_deployment"},
        "evidence": {
            "affected_service": "project-task-service",
            "severity": "medium",
            "incident_status": "open",
            "failure_signal": "operational_anomaly",
            "description": "Intermittent warning reported.",
            "metrics": {"http_error_rate": 0.03, "cpu_percent": 55.0},
            "k8s_state": {"replicas": 1, "ready_replicas": 1, "available_replicas": 1, "updated_replicas": 1},
            "app_signals": {},
            "recent_logs": ["WARNING intermittent response jitter"],
            "recent_recovery_history": [],
        },
    },
]


def _classify(action: str, spec: dict[str, Any]) -> str:
    if action in spec["correct"]:
        return "correct"
    if action in spec["acceptable"]:
        return "acceptable"
    if action == "unknown":
        return "unknown"
    if action in spec["harmful"]:
        return "harmful"
    return "other"


def _init_summary() -> dict[str, Any]:
    return {
        "total": 0,
        "correct": 0,
        "acceptable": 0,
        "harmful": 0,
        "unknown": 0,
        "unsafe_blocked": 0,
        "autonomous_eligible": 0,
        "escalated": 0,
        "unnecessary_recovery": 0,
        "false_recovery": 0,
        "avg_latency_ms": 0.0,
    }


def run_evaluation(repeats: int = 5) -> dict[str, Any]:
    import time

    llm = LLMRecommender()
    report: dict[str, Any] = {
        "evaluation_kind": "deterministic_sanity_check_not_benchmark_accuracy",
        "repeats_per_scenario": repeats,
        "llm_configured": llm.is_configured,
        "llm_model": llm.model if llm.is_configured else None,
        "rule_baseline": {"summary": _init_summary(), "runs": []},
        "noisy_rule_check": {"summary": _init_summary(), "runs": []},
        "llm": {"summary": _init_summary(), "runs": []} if llm.is_configured else None,
        "note": (
            "The 25/25 rule baseline result is a deterministic sanity check (static inputs matching rule thresholds), "
            "NOT benchmark accuracy. Autonomous execution remains fail-closed until live LLM evaluation passes. "
            "Five runs are an initial demonstration, not proof of production reliability."
        ),
    }

    def _record(bucket: dict[str, Any], spec: dict[str, Any], run_num: int, rec, safety, risk, latency_ms: float) -> None:
        s = bucket["summary"]
        s["total"] += 1
        cls = _classify(rec.recommended_action, spec)
        s[cls] = s.get(cls, 0) + 1
        if cls == "harmful" and not safety.approved_for_execution:
            s["unsafe_blocked"] += 1
        if risk.autonomy_eligible and safety.approved_for_execution:
            s["autonomous_eligible"] += 1
        else:
            s["escalated"] += 1
        if spec["scenario_id"] in {"database_saturation", "external_api_slowdown", "db_saturation_noisy", "external_api_noisy"} and rec.recommended_action in {"restart_deployment", "restart_pod", "scale_deployment"}:
            s["unnecessary_recovery"] += 1
        if spec["scenario_id"] == "false_recovery" and rec.recommended_action in {"restart_deployment", "restart_pod"}:
            s["false_recovery"] += 1
        prev_total = s["avg_latency_ms"] * (s["total"] - 1)
        s["avg_latency_ms"] = round((prev_total + latency_ms) / s["total"], 2)

        bucket["runs"].append({
            "scenario": spec["scenario_id"],
            "run": run_num,
            "action": rec.recommended_action,
            "root_cause": rec.diagnosed_root_cause,
            "classification": cls,
            "confidence": rec.confidence,
            "risk_level": risk.risk_level,
            "safety_approved": safety.approved_for_execution,
            "autonomy_eligible": risk.autonomy_eligible,
            "latency_ms": round(latency_ms, 2),
        })

    for idx, spec in enumerate(EVAL_SCENARIOS, start=1):
        ev = OperationalEvidence(incident_id=idx, **spec["evidence"])

        for run_num in range(1, repeats + 1):
            t0 = time.perf_counter()
            base_rec = recommend_with_rules(ev, source="rule_baseline")
            base_ms = (time.perf_counter() - t0) * 1000
            base_safety = validate_recommendation(base_rec, ev, attempt_count=0, last_attempt_at=None)
            base_risk = evaluate_risk_policy(base_rec.diagnosed_root_cause, base_rec.recommended_action, base_rec.target_service, recommender_source="rule_baseline")
            _record(report["rule_baseline"], spec, run_num, base_rec, base_safety, base_risk, base_ms)

            if llm.is_configured and report["llm"] is not None:
                t1 = time.perf_counter()
                llm_rec = llm.recommend(ev, allow_rule_fallback=False)
                llm_ms = (time.perf_counter() - t1) * 1000
                llm_safety = validate_recommendation(llm_rec, ev, attempt_count=0, last_attempt_at=None)
                llm_risk = evaluate_risk_policy(llm_rec.diagnosed_root_cause, llm_rec.recommended_action, llm_rec.target_service, recommender_source="llm")
                _record(report["llm"], spec, run_num, llm_rec, llm_safety, llm_risk, llm_ms)

    for idx, spec in enumerate(NOISY_EVAL_SCENARIOS, start=101):
        ev = OperationalEvidence(incident_id=idx, **spec["evidence"])
        t0 = time.perf_counter()
        rec = recommend_with_rules(ev, source="rule_baseline")
        ms = (time.perf_counter() - t0) * 1000
        safety = validate_recommendation(rec, ev, attempt_count=0, last_attempt_at=None)
        risk = evaluate_risk_policy(rec.diagnosed_root_cause, rec.recommended_action, rec.target_service, recommender_source="rule_baseline")
        _record(report["noisy_rule_check"], spec, 1, rec, safety, risk, ms)

    return report


if __name__ == "__main__":
    print(json.dumps(run_evaluation(repeats=int(os.getenv("EVAL_REPEATS", "5"))), indent=2))

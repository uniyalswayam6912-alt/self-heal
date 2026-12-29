from backend.auth_service.database import SessionLocal
from backend.observability.incidents import AnomalyFinding, IncidentRecord
from backend.recovery_intelligence.anomaly import (
    LogisticAnomalyDetector,
    RuleAnomalyDetector,
    train_and_evaluate_anomaly_models,
)
from backend.recovery_intelligence.recommender import LLMRecommender
from backend.recovery_intelligence.risk_policy import (
    DEFAULT_AUTONOMOUS_PAIRS,
    evaluate_risk_policy,
    get_enabled_autonomous_pairs,
)
from backend.recovery_intelligence.service import recommend_for_incident


def test_ml_anomaly_detector_trains_and_beats_rule_recall_on_held_out_test():
    model, report = train_and_evaluate_anomaly_models()
    assert model.is_trained is True
    assert report["splits"] == {"train": 360, "validation": 120, "held_out_test": 180}
    assert report["ml_model"]["precision"] >= 0.85
    assert report["ml_model"]["recall"] >= 0.90
    assert report["ml_model"]["median_detection_ms"] <= 60000.0
    assert report["ml_model"]["recall"] >= report["rule_baseline"]["recall"]

    # Subtle combined anomaly detected by ML model
    subtle_metrics = {
        "http_error_rate": 0.042,
        "p95_latency_seconds": 0.9,
        "cpu_percent": 50.0,
        "memory_rss_mb": 200.0,
        "kafka_consumer_lag": 85.0,
        "external_api_failure_rate": 0.01,
        "job_failure_rate": 0.01,
    }
    pred_ml = model.predict(subtle_metrics, {"replicas": 1, "ready_replicas": 1}, {"db_connections_pct": 80.0})
    pred_rule = RuleAnomalyDetector().predict(subtle_metrics, {"replicas": 1, "ready_replicas": 1}, {"db_connections_pct": 80.0})
    assert pred_ml.is_anomaly is True
    assert pred_rule.is_anomaly is False


def test_recommend_persists_anomaly_finding():
    db = SessionLocal()
    try:
        inc = IncidentRecord(
            tenant_id="default",
            failure_type="worker_unhealthy",
            severity="critical",
            affected_service="background-job-worker",
            status="open",
            description="Worker stopped",
        )
        db.add(inc)
        db.commit()
        db.refresh(inc)
        inc_id = inc.id
    finally:
        db.close()

    recommend_for_incident(
        incident_id=inc_id,
        session_factory=SessionLocal,
        recommender=LLMRecommender(api_key=""),
        metrics_override={"job_failure_rate": 0.45, "http_error_rate": 0.0},
        k8s_state_override={"replicas": 1, "ready_replicas": 0},
        app_signals_override={},
        logs=["ERROR worker exited unexpectedly"],
    )

    db = SessionLocal()
    try:
        findings = db.query(AnomalyFinding).filter(AnomalyFinding.incident_id == inc_id).all()
        assert len(findings) == 1
        assert findings[0].is_anomaly is True
        assert findings[0].detector_source in {"ml_model", "rule_baseline"}
    finally:
        db.close()


def test_default_autonomous_pair_restricted_to_crashed_stateless_worker(monkeypatch):
    monkeypatch.delenv("AUTONOMOUS_ENABLED_PAIRS", raising=False)
    pairs = get_enabled_autonomous_pairs()
    assert pairs == DEFAULT_AUTONOMOUS_PAIRS
    assert ("worker_or_process_crash", "restart_pod", "background-job-worker") in pairs
    assert ("worker_or_process_crash", "restart_deployment", "background-job-worker") not in pairs

    # When autonomy enabled & dependencies healthy -> eligible for restart_pod
    ok = evaluate_risk_policy(
        fault="worker_or_process_crash",
        action="restart_pod",
        target="background-job-worker",
        recommender_source="rule_based",
        autonomy_enabled=True,
        dependencies_healthy=True,
    )
    assert ok.autonomy_eligible is True

    # restart_deployment on background-job-worker is NOT autonomous by default
    dep_blocked = evaluate_risk_policy(
        fault="worker_or_process_crash",
        action="restart_deployment",
        target="background-job-worker",
        recommender_source="llm",
        autonomy_enabled=True,
        dependencies_healthy=True,
    )
    assert dep_blocked.autonomy_eligible is False

    # Unhealthy dependencies block autonomy
    blocked = evaluate_risk_policy(
        fault="worker_or_process_crash",
        action="restart_pod",
        target="background-job-worker",
        recommender_source="llm",
        autonomy_enabled=True,
        dependencies_healthy=False,
    )
    assert blocked.autonomy_eligible is False
    assert blocked.requires_escalation is True

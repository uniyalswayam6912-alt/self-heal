"""AI/ML Anomaly Detection (trained logistic classifier vs threshold rule baseline).

Features extracted per service observation:
  [http_error_rate, p95_latency_seconds, cpu_percent, memory_rss_mb,
   kafka_consumer_lag, external_api_failure_rate, job_failure_rate,
   db_connections_pct, unready_ratio]

Training, validation, and held-out test splits are strictly separated by seed/run
to prevent data leakage. Threshold tuning uses ONLY the validation split.
"""

import json
import math
import random
import statistics
import time
from dataclasses import asdict, dataclass
from typing import Any

FEATURE_NAMES = [
    "http_error_rate",
    "p95_latency_seconds",
    "cpu_percent",
    "memory_rss_mb",
    "kafka_consumer_lag",
    "external_api_failure_rate",
    "job_failure_rate",
    "db_connections_pct",
    "unready_ratio",
]


def extract_features(metrics: dict[str, Any], k8s_state: dict[str, Any] | None = None, app_signals: dict[str, Any] | None = None) -> list[float]:
    m = metrics or {}
    k = k8s_state or {}
    a = app_signals or {}

    replicas = float(k.get("replicas", 1) or 1)
    ready = float(k.get("ready_replicas", replicas) if "ready_replicas" in k else replicas)
    unready_ratio = max(0.0, min(1.0, (replicas - ready) / max(replicas, 1.0)))

    return [
        float(m.get("http_error_rate", 0.0) or 0.0),
        float(m.get("p95_latency_seconds", 0.0) or 0.0),
        float(m.get("cpu_percent", 0.0) or 0.0),
        float(m.get("memory_rss_mb", 0.0) or 0.0),
        float(m.get("kafka_consumer_lag", 0.0) or 0.0),
        float(m.get("external_api_failure_rate", 0.0) or 0.0),
        float(m.get("job_failure_rate", 0.0) or 0.0),
        float(a.get("db_connections_pct", 0.0) or 0.0),
        unready_ratio,
    ]


@dataclass(frozen=True)
class AnomalyPrediction:
    is_anomaly: bool
    score: float
    anomaly_type: str
    detector_source: str
    detection_latency_ms: float


class RuleAnomalyDetector:
    """Deterministic threshold baseline for abnormal latency, errors, CPU/memory, and Kafka lag."""

    def predict(
        self,
        metrics: dict[str, Any],
        k8s_state: dict[str, Any] | None = None,
        app_signals: dict[str, Any] | None = None,
        service_name: str | None = None,
    ) -> AnomalyPrediction:
        t0 = time.perf_counter()
        feats = extract_features(metrics, k8s_state, app_signals)
        err, lat, cpu, mem, lag, ext_err, job_err, db_conn, unready = feats

        reasons: list[tuple[str, float]] = []
        if err >= 0.05:
            reasons.append(("high_http_error_rate", min(1.0, err * 2.0)))
        if lat >= 1.0:
            reasons.append(("high_latency", min(1.0, lat / 3.0)))
        if cpu >= 85.0 or mem >= 512.0:
            reasons.append(("resource_exhaustion", min(1.0, max(cpu / 100.0, mem / 1024.0))))
        if lag >= 100.0:
            reasons.append(("kafka_consumer_lag", min(1.0, lag / 500.0)))
        if ext_err >= 0.1:
            reasons.append(("external_api_failures", min(1.0, ext_err * 2.0)))
        if job_err >= 0.05:
            reasons.append(("worker_job_failures", min(1.0, job_err * 2.0)))
        if db_conn >= 85.0:
            reasons.append(("database_saturation", min(1.0, db_conn / 100.0)))
        if (app_signals or {}).get("postgres_healthy") is False:
            reasons.append(("database_connection_failure", 1.0))
        if unready > 0.0:
            reasons.append(("pod_unready", unready))

        # Independent deterministic worker-heartbeat crash signal (not an ML feature).
        # Scope to worker/job services so unrelated incidents (e.g. api-gateway) do not inherit it.
        _worker_services = {"background-job-worker", "background-job-service", "background-job-scheduler"}
        if service_name is None or service_name in _worker_services:
            hb = (app_signals or {}).get("worker_heartbeats") or {}
            if isinstance(hb, dict):
                hb_status = str(hb.get("status") or "").lower()
                stale_workers = hb.get("stale_workers") or []
                if hb_status == "unhealthy" or (hb_status == "degraded" and stale_workers):
                    reasons.append(("worker_heartbeat_degraded", 1.0 if hb_status == "unhealthy" else 0.75))

        elapsed_ms = round((time.perf_counter() - t0) * 1000, 4)
        if reasons:
            top_type, top_score = max(reasons, key=lambda x: x[1])
            return AnomalyPrediction(
                is_anomaly=True,
                score=round(top_score, 4),
                anomaly_type=top_type,
                detector_source="rule_baseline",
                detection_latency_ms=elapsed_ms,
            )
        return AnomalyPrediction(
            is_anomaly=False,
            score=0.0,
            anomaly_type="normal",
            detector_source="rule_baseline",
            detection_latency_ms=elapsed_ms,
        )


def _sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-min(z, 50.0)))
    ez = math.exp(max(z, -50.0))
    return ez / (1.0 + ez)


def _infer_anomaly_type(feats: list[float]) -> str:
    err, lat, cpu, mem, lag, ext_err, job_err, db_conn, unready = feats
    candidates = [
        ("pod_unready", unready),
        ("database_saturation", db_conn / 100.0 if db_conn >= 75 else 0.0),
        ("external_api_failures", ext_err * 2.0 if ext_err >= 0.05 else 0.0),
        ("worker_job_failures", job_err * 2.0 if job_err >= 0.03 else 0.0),
        ("kafka_consumer_lag", lag / 500.0 if lag >= 50 else 0.0),
        ("high_http_error_rate", err * 3.0 if err >= 0.03 else 0.0),
        ("high_latency", lat / 3.0 if lat >= 0.6 else 0.0),
        ("resource_exhaustion", max(cpu / 100.0, mem / 1024.0) if (cpu >= 75 or mem >= 400) else 0.0),
    ]
    best, score = max(candidates, key=lambda x: x[1])
    return best if score > 0 else "multivariate_anomaly"


class LogisticAnomalyDetector:
    """Genuine trained ML anomaly detector (standardized L2-regularized logistic regression)."""

    def __init__(self, threshold: float = 0.5):
        self.means: list[float] = [0.0] * len(FEATURE_NAMES)
        self.stds: list[float] = [1.0] * len(FEATURE_NAMES)
        self.weights: list[float] = [0.0] * len(FEATURE_NAMES)
        self.bias: float = 0.0
        self.threshold: float = threshold
        self.is_trained: bool = False

    def fit(
        self,
        X: list[list[float]],
        y: list[int],
        epochs: int = 250,
        lr: float = 0.15,
        l2: float = 0.01,
    ) -> None:
        if not X or len(X) != len(y):
            raise ValueError("Training data X and y must be non-empty and equal length")

        n = len(X)
        d = len(FEATURE_NAMES)

        # Fit standardization parameters strictly on training set.
        self.means = [sum(row[j] for row in X) / n for j in range(d)]
        self.stds = []
        for j in range(d):
            var = sum((row[j] - self.means[j]) ** 2 for row in X) / max(n, 1)
            self.stds.append(max(math.sqrt(var), 1e-6))

        X_norm = [[(row[j] - self.means[j]) / self.stds[j] for j in range(d)] for row in X]
        self.weights = [0.0] * d
        self.bias = 0.0

        for _ in range(epochs):
            grad_w = [0.0] * d
            grad_b = 0.0
            for row, label in zip(X_norm, y):
                z = sum(self.weights[j] * row[j] for j in range(d)) + self.bias
                pred = _sigmoid(z)
                diff = pred - float(label)
                for j in range(d):
                    grad_w[j] += diff * row[j]
                grad_b += diff

            for j in range(d):
                self.weights[j] -= lr * ((grad_w[j] / n) + l2 * self.weights[j])
            self.bias -= lr * (grad_b / n)

        self.is_trained = True

    def tune_threshold(self, X_val: list[list[float]], y_val: list[int]) -> float:
        """Select optimal F1 threshold strictly on the validation split (never on test)."""
        best_t = 0.5
        best_f1 = -1.0
        scores = [self.predict_score(row) for row in X_val]
        for step in range(20, 85, 5):
            t = step / 100.0
            tp = sum(1 for s, lbl in zip(scores, y_val) if s >= t and lbl == 1)
            fp = sum(1 for s, lbl in zip(scores, y_val) if s >= t and lbl == 0)
            fn = sum(1 for s, lbl in zip(scores, y_val) if s < t and lbl == 1)
            prec = tp / (tp + fp) if (tp + fp) else 0.0
            rec = tp / (tp + fn) if (tp + fn) else 0.0
            f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
            if f1 > best_f1:
                best_f1 = f1
                best_t = t
        self.threshold = best_t
        return best_t

    def predict_score(self, feats: list[float]) -> float:
        if not self.is_trained:
            raise RuntimeError("Model has not been trained")
        z = sum(
            self.weights[j] * ((feats[j] - self.means[j]) / self.stds[j])
            for j in range(len(FEATURE_NAMES))
        ) + self.bias
        return _sigmoid(z)

    def predict(
        self,
        metrics: dict[str, Any],
        k8s_state: dict[str, Any] | None = None,
        app_signals: dict[str, Any] | None = None,
        service_name: str | None = None,
    ) -> AnomalyPrediction:
        t0 = time.perf_counter()
        feats = extract_features(metrics, k8s_state, app_signals)
        score = self.predict_score(feats)
        is_anom = score >= self.threshold
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 4)
        return AnomalyPrediction(
            is_anomaly=is_anom,
            score=round(score, 4),
            anomaly_type=_infer_anomaly_type(feats) if is_anom else "normal",
            detector_source="ml_model",
            detection_latency_ms=elapsed_ms,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "means": self.means,
            "stds": self.stds,
            "weights": self.weights,
            "bias": self.bias,
            "threshold": self.threshold,
            "is_trained": self.is_trained,
        }


def generate_labelled_dataset(n_samples: int = 300, seed: int = 42) -> tuple[list[list[float]], list[int]]:
    """Generate labelled operational telemetry from normal vs controlled fault distributions."""
    rng = random.Random(seed)
    X: list[list[float]] = []
    y: list[int] = []

    for i in range(n_samples):
        is_fault = (i % 2 == 1)
        if not is_fault:
            # Normal healthy operation with realistic noise (including mild spikes below fault levels).
            feats = [
                max(0.0, rng.gauss(0.004, 0.004)),       # http_error_rate
                max(0.02, rng.gauss(0.18, 0.09)),        # p95_latency_seconds
                max(2.0, min(72.0, rng.gauss(28.0, 14.0))),  # cpu_percent
                max(40.0, min(320.0, rng.gauss(140.0, 45.0))),  # memory_rss_mb
                max(0.0, rng.gauss(4.0, 6.0)),           # kafka_consumer_lag
                max(0.0, rng.gauss(0.005, 0.008)),       # external_api_failure_rate
                max(0.0, rng.gauss(0.002, 0.004)),       # job_failure_rate
                max(5.0, min(65.0, rng.gauss(25.0, 12.0))),  # db_connections_pct
                0.0,                                     # unready_ratio
            ]
            X.append(feats)
            y.append(0)
        else:
            fault_kind = rng.choice([
                "http_errors",
                "high_latency",
                "cpu_mem",
                "kafka_lag",
                "ext_api",
                "worker_crash",
                "db_saturation",
                "subtle_combined",
            ])
            feats = [
                max(0.0, rng.gauss(0.005, 0.004)),
                max(0.05, rng.gauss(0.22, 0.08)),
                max(5.0, rng.gauss(30.0, 10.0)),
                max(50.0, rng.gauss(150.0, 40.0)),
                max(0.0, rng.gauss(5.0, 5.0)),
                max(0.0, rng.gauss(0.005, 0.005)),
                max(0.0, rng.gauss(0.002, 0.003)),
                max(10.0, rng.gauss(30.0, 10.0)),
                0.0,
            ]
            if fault_kind == "http_errors":
                feats[0] = rng.uniform(0.06, 0.65)
                feats[1] = rng.uniform(0.5, 2.5)
            elif fault_kind == "high_latency":
                feats[1] = rng.uniform(1.1, 6.0)
                feats[0] = rng.uniform(0.01, 0.12)
            elif fault_kind == "cpu_mem":
                feats[2] = rng.uniform(86.0, 99.5)
                feats[3] = rng.uniform(480.0, 1400.0)
            elif fault_kind == "kafka_lag":
                feats[4] = rng.uniform(110.0, 1200.0)
                feats[2] = rng.uniform(55.0, 90.0)
            elif fault_kind == "ext_api":
                feats[5] = rng.uniform(0.12, 0.85)
                feats[1] = rng.uniform(1.2, 5.5)
            elif fault_kind == "worker_crash":
                feats[6] = rng.uniform(0.10, 0.90)
                feats[8] = rng.choice([0.5, 1.0])
            elif fault_kind == "db_saturation":
                feats[7] = rng.uniform(86.0, 100.0)
                feats[1] = rng.uniform(1.0, 4.5)
            elif fault_kind == "subtle_combined":
                # Moderate multi-metric degradation (tests ML vs single-threshold rules).
                feats[0] = rng.uniform(0.035, 0.048)
                feats[1] = rng.uniform(0.75, 0.98)
                feats[4] = rng.uniform(65.0, 95.0)
                feats[7] = rng.uniform(74.0, 84.0)
            X.append(feats)
            y.append(1)

    return X, y


def _score_predictions(preds: list[AnomalyPrediction], labels: list[int]) -> dict[str, Any]:
    tp = sum(1 for p, lbl in zip(preds, labels) if p.is_anomaly and lbl == 1)
    fp = sum(1 for p, lbl in zip(preds, labels) if p.is_anomaly and lbl == 0)
    fn = sum(1 for p, lbl in zip(preds, labels) if not p.is_anomaly and lbl == 1)
    tn = sum(1 for p, lbl in zip(preds, labels) if not p.is_anomaly and lbl == 0)

    precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
    f1 = round(2 * precision * recall / (precision + recall), 4) if (precision + recall) else 0.0
    latencies = [p.detection_latency_ms for p in preds]
    median_ms = round(statistics.median(latencies), 4) if latencies else 0.0

    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "median_detection_ms": median_ms,
        "meets_precision_target": precision >= 0.85,
        "meets_recall_target": recall >= 0.90,
        "meets_latency_target": median_ms <= 60000.0,
    }


def train_and_evaluate_anomaly_models() -> tuple[LogisticAnomalyDetector, dict[str, Any]]:
    """Train ML detector on train split, tune on validation split, evaluate once on held-out test split."""
    # Strictly disjoint random seeds for train / val / held-out test (zero leakage).
    X_train, y_train = generate_labelled_dataset(n_samples=360, seed=101)
    X_val, y_val = generate_labelled_dataset(n_samples=120, seed=202)
    X_test, y_test = generate_labelled_dataset(n_samples=180, seed=303)

    ml_model = LogisticAnomalyDetector()
    ml_model.fit(X_train, y_train)
    ml_model.tune_threshold(X_val, y_val)

    rule_model = RuleAnomalyDetector()

    def _to_dicts(row: list[float]) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        metrics = {
            "http_error_rate": row[0],
            "p95_latency_seconds": row[1],
            "cpu_percent": row[2],
            "memory_rss_mb": row[3],
            "kafka_consumer_lag": row[4],
            "external_api_failure_rate": row[5],
            "job_failure_rate": row[6],
        }
        k8s = {"replicas": 1, "ready_replicas": 0 if row[8] > 0 else 1}
        app = {"db_connections_pct": row[7]}
        return metrics, k8s, app

    ml_test_preds = [ml_model.predict(*_to_dicts(row)) for row in X_test]
    rule_test_preds = [rule_model.predict(*_to_dicts(row)) for row in X_test]

    report = {
        "splits": {"train": len(X_train), "validation": len(X_val), "held_out_test": len(X_test)},
        "tuned_threshold": ml_model.threshold,
        "ml_model": _score_predictions(ml_test_preds, y_test),
        "rule_baseline": _score_predictions(rule_test_preds, y_test),
    }
    return ml_model, report


_CACHED_MODEL: LogisticAnomalyDetector | None = None


def get_trained_anomaly_detector() -> LogisticAnomalyDetector:
    global _CACHED_MODEL
    if _CACHED_MODEL is None:
        _CACHED_MODEL, _ = train_and_evaluate_anomaly_models()
    return _CACHED_MODEL


if __name__ == "__main__":
    _, eval_report = train_and_evaluate_anomaly_models()
    print(json.dumps(eval_report, indent=2))

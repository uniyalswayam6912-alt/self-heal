# Self-Heal Platform

Self-Heal is an AI-powered autonomous microservices self-healing platform built on FastAPI, PostgreSQL, Redis, Kafka, Prometheus, Grafana, and Kubernetes (Kind).

## Architecture

1. **Six Business Microservices**
   - **API Gateway (`backend/api_gateway/`, port `8010:8000`)**: Routes requests, enforces timeouts/error handling, exposes `/dashboard` and `/dashboard/api/*`.
   - **Authentication Service (`backend/auth_service/`, port `8001:8000`)**: Registration, login, bcrypt password hashing, JWT issuance/validation.
   - **Project & Task Service (`backend/project_task_service/`, port `8002:8000`)**: Tenant/owner-scoped Project and Task CRUD.
   - **Background Job Service (`backend/background_job_service/`, port `8003:8000` + worker & scheduler)**: Kafka-backed job execution, retries, and status persistence.
   - **Notification Service (`backend/notification_service/`, port `8007:8000`)**: Kafka consumer, SMTP email delivery, dead-letter publishing, escalation notifications.
   - **Integration Service (`backend/integration_service/`, port `8008:8000`)**: Encrypted external credentials, OAuth refresh, webhook signature verification, rate-limit/retry handling.

2. **Observability & Failure Simulation (Phases 2–3)**
   - Shared JSON structured logging (`backend/observability/logging.py`), Prometheus `/metrics`, `/health/live` and `/health/ready` probes.
   - PostgreSQL incident & recovery models (`IncidentRecord`, `RecoveryHistory`, `AnomalyFinding`, `AutonomyPolicyRecord`, `RecoveryDecisionRecord`, `RecoveryAuthorization`, `EscalationRecord`).
   - Controlled, dev/test-only Failure Simulator (`backend/failure_simulator/`).

3. **Recovery Coordination & AI/ML Intelligence (Phases 4–5)**
   - **Anomaly Detection (`backend/recovery_intelligence/anomaly.py`)**: Trained `LogisticAnomalyDetector` (L2-regularized) vs `RuleAnomalyDetector` baseline.
   - **Diagnosis & Recommendation (`backend/recovery_intelligence/recommender.py`)**: Configured LLM recommender with sanitized telemetry and deterministic rule fallback.
   - **Deterministic Safety & Versioned Risk Policy (`backend/recovery_intelligence/safety.py`, `risk_policy.py`, `safeguards.py`)**: Fail-closed autonomy (by default, only `restart_pod` for a specifically identified crashed/hung `background-job-worker` pod with `>=2` replicas and healthy dependencies is eligible when `AUTONOMY_ENABLED=true`), single-use short-lived authorizations, target locks, global rate limit, kill switch, circuit breaker, and max 2 failed attempts before escalation. Unavailable/timed-out/invalid LLM responses escalate rather than falling back to arbitrary rules.
   - **Recovery Coordinator (`backend/recovery_coordinator/`)**: Sole Kubernetes execution authority (`restart_pod`, `restart_deployment`, `scale_deployment` within RBAC and replica limits) + application-level outcome verification (`verifier.py`).

4. **Operations Dashboard (Phase 6)**
   - Served at `/dashboard` on API Gateway (`backend/dashboard/`).
   - Displays live service health, Prometheus metrics, incidents, ML anomaly findings, recovery decisions, escalations, and server-bounded autonomy policy controls.

## Setup & Configuration

1. Copy `.env.example` to `.env` and configure required secrets (`JWT_SECRET_KEY`, `DATABASE_URL`, `POSTGRES_*`, `INTEGRATION_ENCRYPTION_KEY`, `SMTP_*`, and optionally `LLM_API_KEY` / `LLM_MODEL`).
2. Start Docker Compose:
   ```bash
   docker compose up -d --build
   ```
3. Run database migrations:
   ```bash
   docker compose run --rm -e PYTHONPATH=/app -v ./backend:/app/backend api-gateway alembic upgrade head
   ```
4. For Kind Kubernetes deployment:
   ```bash
   kubectl apply -k k8s/
   ```

## Dashboard Access

1. Open `http://localhost:8010/dashboard` (Docker Compose) or port-forward `svc/api-gateway` in Kind (`kubectl port-forward -n self-heal svc/api-gateway 8010:80`).
2. Sign in with a registered user from `/auth/register` + `/auth/login`.
3. Inspect live service health, incidents, AI/ML findings, approve/reject/execute sensitive recovery decisions, manage escalations, and tighten autonomy policies within server-enforced limits.

## Demonstration & Testing

- **Full automated test suite** (run inside service container with project mounts):
  ```bash
  python -m pytest -q
  ```
  Verified result: **88 passed**.

- **ML Anomaly Detection evaluation**:
  ```bash
  python -m backend.recovery_intelligence.anomaly
  ```
  Measured on held-out test split (`n=180`):
  - **ML Model (`LogisticAnomalyDetector`)**: Precision `0.9574`, Recall `1.0000`, F1 `0.9782`, median detection time `0.0023 ms`.
  - **Rule Baseline (`RuleAnomalyDetector`)**: Precision `1.0000`, Recall `0.9333`, F1 `0.9655`, median detection time `0.0011 ms`.

- **Phase 7 12-Scenario System Validation**:
  ```bash
  python -m backend.recovery_intelligence.system_validation
  ```
  Measured result: **12/12 scenarios passed**, **0 false or unnecessary recoveries**.

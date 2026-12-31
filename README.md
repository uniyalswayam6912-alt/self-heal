# Self-Heal Showcase Platform (Kind)

Self-Heal is an AI-powered autonomous microservices self-healing platform running on **Kubernetes (Kind)** as its sole supported showcase runtime.

## Architecture

1. **Six Business Microservices** (Kubernetes Deployments & Services in namespace `self-heal`)
   - **API Gateway (`backend/api_gateway/`, NodePort `30080:8000`)**: Routes requests, enforces timeouts/error handling, serves the unified **Self-Heal Dashboard** at `/dashboard` and `/dashboard/api/*`.
   - **Authentication Service (`backend/auth_service/`)**: Registration, login, Argon2 password hashing, JWT issuance/validation with server-assigned `tenant_id`.
   - **Project & Task Service (`backend/project_task_service/`)**: Owner/tenant-scoped Project and Task CRUD.
   - **Background Job Service (`backend/background_job_service/` + 2-replica `background-job-worker` & `background-job-scheduler`)**: Kafka-backed job execution, retries, Downward API `POD_NAME` Redis heartbeats, and status persistence.
   - **Notification Service (`backend/notification_service/`)**: Kafka consumer, SMTP email delivery, dead-letter publishing, escalation notifications.
   - **Integration Service (`backend/integration_service/`)**: Encrypted external credentials, OAuth refresh, webhook signature verification, rate-limit/retry handling.

2. **Infrastructure & Observability**
   - **PostgreSQL (`db`)** with `postgres-pvc`, **Redis (`redis`)**, **Kafka (`kafka`)**, and **Prometheus (`prometheus`, NodePort `30090:9090`)** with persisted scrape config and alert rules (`k8s/monitoring/prometheus-config.yaml`).
   - Prometheus metrics (`CPU`, `memory`, `p95 latency`, `HTTP error rate`, `Kafka lag`, `job failure rate`, `external API failure rate`) are integrated directly into the Self-Heal dashboard.
   - **Grafana (`k8s/monitoring/grafana.yaml`)** is optional for internal debugging only and is not part of the default Kustomize deployment.

3. **Recovery Intelligence & Coordinator**
   - **Anomaly Detection (`backend/recovery_intelligence/anomaly.py`)**: `LogisticAnomalyDetector` vs `RuleAnomalyDetector` baseline.
   - **Diagnosis & Recommendation (`backend/recovery_intelligence/recommender.py`)**: Configured LLM primary recommender with sanitized telemetry + ML findings; unavailable/invalid LLM escalates except for the explicitly permitted `background-job-worker` `restart_pod` rule case.
   - **Deterministic Safety & Versioned Risk Policy (`backend/recovery_intelligence/safety.py`, `risk_policy.py`, `safeguards.py`)**: Restricted autonomy (`worker_or_process_crash:restart_pod:background-job-worker` with `>=2` replicas and healthy PostgreSQL/Redis/Kafka dependencies), single-use fingerprint-bound authorizations, atomic target locks, incident processing leases, global rate limits, kill switch, circuit breaker, and max 2 failed attempts before escalation.
   - **Recovery Coordinator (`backend/recovery_coordinator/`)**: Sole Kubernetes execution authority + application-level outcome verification (`verifier.py`, including canary background job execution).

4. **Unified Self-Heal Dashboard (`/dashboard`)**
   - Eight sections: **Overview**, **Services**, **Incidents**, **Recovery Intelligence**, **Recovery History**, **Escalations**, **Autonomy Policies**, and **Recovery Lab**.

## Prerequisites

- Docker (for building local images)
- `kind` and `kubectl` (with built-in Kustomize support)

## Quick Start (Kind Only)

1. **Create the Kind cluster:**
   ```bash
   kind create cluster --name self-heal --config k8s/kind-config.yaml
   ```

2. **Build all images and load them into Kind:**
   ```bash
   docker build -t self-heal-api-gateway:latest -f backend/api_gateway/Dockerfile .
   docker build -t self-heal-auth-service:latest -f backend/auth_service/Dockerfile .
   docker build -t self-heal-project-task-service:latest -f backend/project_task_service/Dockerfile .
   docker build -t self-heal-background-job-service:latest -f backend/background_job_service/Dockerfile .
   docker build -t self-heal-background-job-worker:latest -f backend/background_job_service/Dockerfile.worker .
   docker build -t self-heal-background-job-scheduler:latest -f backend/background_job_service/Dockerfile.scheduler .
   docker build -t self-heal-notification-service:latest -f backend/notification_service/Dockerfile .
   docker build -t self-heal-integration-service:latest -f backend/integration_service/Dockerfile .
   docker build -t self-heal-recovery-coordinator:latest -f backend/recovery_coordinator/Dockerfile .

   kind load docker-image \
     self-heal-api-gateway:latest \
     self-heal-auth-service:latest \
     self-heal-project-task-service:latest \
     self-heal-background-job-service:latest \
     self-heal-background-job-worker:latest \
     self-heal-background-job-scheduler:latest \
     self-heal-notification-service:latest \
     self-heal-integration-service:latest \
     self-heal-recovery-coordinator:latest \
     --name self-heal
   ```

3. **Create the namespace and `self-heal-secrets` Secret:**
   Copy `k8s/secret.example.yaml` to a local file outside git (e.g. `k8s/secret.local.yaml`), fill in strong values, and apply:
   ```bash
   kubectl apply -f k8s/namespace.yaml
   kubectl apply -f k8s/secret.local.yaml
   ```
   *(Keep `APP_ENV` and `FAILURE_SIMULATION_ENABLED` in `k8s/configmap.yaml`, not in the Secret.)*

4. **Deploy everything via Kustomize (includes RBAC, ConfigMap, Prometheus config, PVC storage, migrations Job, all 6 services, 2 worker replicas, scheduler, and Recovery Coordinator):**
   ```bash
   kubectl apply -k k8s/
   kubectl wait --for=condition=complete job/alembic-migrate -n self-heal --timeout=120s
   kubectl get pods -n self-heal
   ```

5. **Create a verified operator account (server-side tenant membership):**
   ```bash
   curl -s -X POST http://localhost:30080/auth/register \
     -H "Content-Type: application/json" \
     -d '{"email":"operator@example.com","password":"StrongPassword123!"}'
   kubectl exec -n self-heal deployment/db -- \
     psql -U selfheal_user -d selfheal \
     -c "UPDATE users SET tenant_id='showcase' WHERE email='operator@example.com';"
   ```

6. **Access the unified dashboard:**
   - Open `http://localhost:30080/dashboard` and sign in as `operator@example.com`.
   - *(Optional internal debugging)* Grafana can be applied separately if needed: `kubectl apply -f k8s/monitoring/grafana.yaml`.

7. **Shutdown:**
   ```bash
   kind delete cluster --name self-heal
   ```

## Recovery Lab & Verified Showcase Flow

- In **Recovery Lab**, trigger `worker_crash` (requires `APP_ENV=development` and `FAILURE_SIMULATION_ENABLED=true`, both persisted in `k8s/configmap.yaml`).
- Verified autonomous recovery flow (demonstrated in **incident 65**):
  1. Degraded worker heartbeat detected with a healthy sibling replica.
  2. Evidence collected & validated against the deterministic safety policy and risk table.
  3. Single-use fingerprint-bound authorization issued and consumed atomically.
  4. Recovery Coordinator restarts the exact unhealthy Kubernetes pod (least-privilege RBAC persisted in `k8s/recovery/rbac.yaml`).
  5. Replacement readiness, fresh pod heartbeat, and canary background job completion verified before resolving the incident.

## Testing

- **E2E & Coordinator regression suite:** `python -m pytest tests/test_system_e2e.py tests/test_recovery_coordinator.py -v`
- **Kustomize validation:** `kubectl kustomize k8s/`
- **ML Anomaly Detection evaluation:** `python -m backend.recovery_intelligence.anomaly`
- **Legacy note:** Docker Compose is retired as a supported showcase runtime. Existing `docker-compose.yml` files are preserved for reference only and are not used for setup.

## Troubleshooting

- **403 on `/dashboard/api/*`**: Ensure the operator user has a non-null `tenant_id` in PostgreSQL `users` table and sign in again so the JWT includes `tenant_id`.
- **403 on `/dashboard/api/lab/*`**: Verify `APP_ENV=development` (or `testing`) and `FAILURE_SIMULATION_ENABLED=true` in `k8s/configmap.yaml` and not overridden in `self-heal-secrets`.
- **403 Forbidden on Kubernetes pod/deployment calls**: Run `kubectl apply -k k8s/` to ensure both `recovery-coordinator-role` and `self-heal-recovery-coordinator` RBAC manifests are applied.

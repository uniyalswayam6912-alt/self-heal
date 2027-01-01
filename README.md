# Self-Heal

**Self-Heal** is an AI-powered self-healing platform for microservices, demonstrated on Kubernetes using **Kind**. It detects service failures, gathers operational evidence, uses an LLM to recommend a response, validates that recommendation through deterministic safety policies, and either executes an approved recovery or escalates to a human.

The showcase focuses on two outcomes:

- **Autonomous recovery:** a crashed background worker is restarted and its application-level recovery is verified.
- **Safe escalation:** a PostgreSQL connection failure is classified as high risk and left for human intervention instead of attempting an unsafe automatic fix.

## Architecture

### Business services

Six business microservices run in the `self-heal` Kubernetes namespace:

1. **API Gateway** (`backend/api_gateway/`, NodePort `30080:8000`): routes requests and serves the unified dashboard at `/dashboard` and its API at `/dashboard/api/*`.
2. **Authentication Service** (`backend/auth_service/`): registration, login, Argon2 password hashing, and JWT authentication with server-assigned tenant identity.
3. **Project & Task Service** (`backend/project_task_service/`): tenant- and owner-scoped project and task operations.
4. **Background Job Service** (`backend/background_job_service/`): Kafka-backed job processing, retries, worker heartbeats, and status persistence. It includes the worker and scheduler workloads.
5. **Notification Service** (`backend/notification_service/`): Kafka consumption, email delivery, dead-letter publishing, and escalation notifications.
6. **Integration Service** (`backend/integration_service/`): encrypted external credentials, OAuth refresh, webhook verification, and rate-limit/retry handling.

### Infrastructure and observability

- PostgreSQL, Redis, Kafka, and Prometheus run in the cluster.
- Prometheus metrics, including CPU, memory, latency, HTTP errors, Kafka lag, job failures, and external API failures, feed the Self-Heal dashboard.
- Grafana is optional for internal debugging and is not part of the default Kustomize deployment.

### Recovery intelligence and execution

- **Detection and anomaly analysis** (`backend/recovery_intelligence/`): combines service health and telemetry with anomaly findings.
- **LLM diagnosis and recommendation** (`backend/recovery_intelligence/recommender.py`): uses the configured OpenRouter-compatible chat-completions API and sanitized operational evidence. The LLM recommends; it does not execute recovery.
- **Deterministic safety policy** (`safety.py`, `risk_policy.py`, `safeguards.py`): independently validates proposed actions, applies risk limits, and enforces safeguards such as authorization, locks, processing leases, rate limits, a kill switch, and a circuit breaker.
- **Recovery Coordinator** (`backend/recovery_coordinator/`): the sole Kubernetes execution authority. It performs approved actions and verifies application-level outcomes, including a canary background job.

Autonomous execution is deliberately restricted. The showcase policy permits restarting a confirmed unhealthy `background-job-worker` only when at least two replicas are configured and PostgreSQL, Redis, and Kafka are healthy. High-risk, unsupported, or insufficiently evidenced cases are escalated rather than automatically modified.

### Dashboard

The unified dashboard is served at `/dashboard` and contains:

- Overview
- Services
- Incidents
- Recovery Intelligence
- Recovery History
- Escalations
- Autonomy Policies
- Recovery Lab

## Prerequisites

- Docker
- `kind`
- `kubectl` with Kustomize support
- An OpenRouter API key (or compatible LLM API key) for LLM diagnosis and recommendations

## Quick start (Kind)

Run these commands from the repository root.

### 1. Create the cluster

```bash
kind create cluster --name self-heal --config k8s/kind-config.yaml
```

### 2. Build the images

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
```

### 3. Load the images into Kind

```bash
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

### 4. Configure secrets

Copy `k8s/secret.example.yaml` to a local file that is not committed to Git, such as `k8s/secret.local.yaml`. Fill in the required strong credentials, including the LLM API key, then apply it:

```bash
kubectl apply -f k8s/namespace.yaml
kubectl apply -f k8s/secret.local.yaml
```

Keep non-secret settings such as `APP_ENV` and `FAILURE_SIMULATION_ENABLED` in `k8s/configmap.yaml`, not in the Secret. Never commit real credentials or the local Secret file.

### 5. Deploy the platform

```bash
kubectl apply -k k8s/
kubectl wait --for=condition=complete job/alembic-migrate -n self-heal --timeout=120s
kubectl get pods -n self-heal
```

### 6. Create an operator account

Register an account through the API:

```bash
curl -s -X POST http://localhost:30080/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"operator@example.com","password":"REPLACE_WITH_A_STRONG_PASSWORD"}'
```

Assign the account to the showcase tenant from PostgreSQL:

```bash
kubectl exec -n self-heal deployment/db -- \
  psql -U selfheal_user -d selfheal \
  -c "UPDATE users SET tenant_id='showcase' WHERE email='operator@example.com';"
```

Use your registered email and password to sign in.

### 7. Open the dashboard

Visit [http://localhost:30080/dashboard](http://localhost:30080/dashboard).

Grafana is optional and can be deployed separately for internal debugging:

```bash
kubectl apply -f k8s/monitoring/grafana.yaml
```

### 8. Delete the Kind cluster

```bash
kind delete cluster --name self-heal
```

## Verified showcase scenarios

Failure simulation is available in the Recovery Lab when `APP_ENV=development` and `FAILURE_SIMULATION_ENABLED=true` are set in `k8s/configmap.yaml`.

### 1. Worker crash: autonomous recovery

A live showcase run (incident **#110**) demonstrated:

1. The background worker crash was detected.
2. The recovery pipeline gathered evidence and evaluated the proposed action against the deterministic safety policy.
3. The Recovery Coordinator executed the approved `restart_pod` action.
4. Application-level verification passed, including pod readiness, worker heartbeat, job backlog, absence of new or duplicate job failures, and successful canary job completion.
5. The incident reached `autonomous_executed` with verification passed and no escalation.

### 2. PostgreSQL connection failure: human escalation

A live showcase run (incident **#111**) demonstrated:

1. PostgreSQL health checks failed, with all three application probes returning HTTP 503.
2. The incident was classified as high risk.
3. The platform created escalation **#51** and did not execute an autonomous recovery action.
4. The escalation was deliberately left open for human investigation and remediation.

These incident numbers identify the recorded showcase runs; new deployments and simulations will create their own incident IDs.

## Testing and validation

Run the full test suite:

```bash
python -m pytest
```

Useful targeted checks:

```bash
python -m pytest tests/test_system_e2e.py tests/test_recovery_coordinator.py -v
kubectl kustomize k8s/
python -m backend.recovery_intelligence.anomaly
```

## Troubleshooting

- **403 on `/dashboard/api/*`:** confirm the operator has a non-null `tenant_id` in the PostgreSQL `users` table, then sign in again so the JWT contains the tenant identity.
- **403 on `/dashboard/api/lab/*`:** check that `APP_ENV=development` (or `testing`) and `FAILURE_SIMULATION_ENABLED=true` are set in `k8s/configmap.yaml`.
- **Recovery Coordinator Kubernetes permission errors:** reapply the deployment and RBAC resources with `kubectl apply -k k8s/`.
- **LLM diagnosis unavailable:** verify that the LLM API key is present in the Kubernetes Secret and that the configured provider endpoint and model are reachable. The deterministic safety policy remains the authority for whether a recommendation may execute.

## Runtime support

Kubernetes on Kind is the supported showcase runtime. Docker Compose files, if present, are retained for reference and are not part of the documented showcase setup.

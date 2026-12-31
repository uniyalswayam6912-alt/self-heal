# Self-Heal Progress

## Phase 1: Six Business Services
- **Status:** Completed and verified
- **Scope:** API Gateway, Auth Service, Project & Task Service, Background Job Service (Kafka worker + scheduler), Notification Service (Kafka + SMTP + DLQ), Integration Service (Fernet encryption, OAuth refresh, HMAC webhooks, Retry-After).

## Phase 2: Monitoring & Observability
- **Status:** Completed and verified
- **Scope:** Structured JSON logging with secret redaction & `X-Request-ID`, Prometheus `/metrics` on all 6 services, `/health/live` & `/health/ready`, Prometheus + Alertmanager rules, Grafana provisioning & overview dashboard, `incident_records` & `recovery_history` models (`0005`).

## Phase 3: Failure Simulation
- **Status:** Completed and verified
- **Scope:** Time-limited, reversible, dev/test-only failure simulator (`backend/failure_simulator/`) across API Gateway, Background Job Worker, Kafka, PostgreSQL, and Integration Service.

## Phase 4: Kubernetes & Recovery Coordination
- **Status:** Completed and verified
- **Scope:** Kind cluster (`kind-self-heal`), K8s Deployments/Services/PVCs/Probes, namespace-scoped RBAC, and `RecoveryCoordinator` with cooldowns, retry limits, replica bounds, and health verification (`0006`).

## Phase 5: AI/ML Detection, Diagnosis & Autonomous Recovery
- **Status:** Completed and verified (rule baseline + trained ML anomaly detector + mocked LLM; live LLM evaluation unverified without `LLM_API_KEY`)
- **Implemented:**
  - `backend/recovery_intelligence/anomaly.py`: Pure-Python `LogisticAnomalyDetector` (standardized L2 logistic regression) vs `RuleAnomalyDetector` threshold baseline, strictly separated train (`360`) / validation (`120`) / held-out test (`180`) splits, `AnomalyFinding` persistence (`0009`).
  - `backend/recovery_intelligence/evidence.py`: Telemetry/log/history sanitizer (redacts secrets, emails/PII, simulator metadata) + stable bucketed `evidence_fingerprint`.
  - `backend/recovery_intelligence/recommender.py`: OpenAI-compatible `LLMRecommender` + advisory `recommend_with_rules` fallback; low-confidence/malformed → `unknown`.
  - `backend/recovery_intelligence/risk_policy.py`: Versioned deterministic risk table v`1.0.0` keyed by `(fault, action, target)`; fail-closed default (`AUTONOMY_ENABLED=false`); when enabled, defaults to crashed stateless worker (`background-job-worker`) only with healthy dependencies.
  - `backend/recovery_intelligence/safeguards.py` & `safety.py`: Single-use short-lived authorization tokens (`0008`), kill switch, per-target locks, global hourly rate limit, circuit breaker, max 2 failed attempts per incident.
  - `backend/recovery_intelligence/escalation.py`: Tenant-isolated Escalation Manager reusing Notification Service with team routing, acknowledgement, assignment, verification-gated resolution, and audit logs.
- **ML Evaluation Results (held-out test, 180 samples):**
  - **ML Model (`LogisticAnomalyDetector`)**: Precision `0.9574` (target >=0.85), Recall `1.0000` (target >=0.90), F1 `0.9782`, Median detection latency `0.0023 ms` (target <=60,000 ms).
  - **Rule Baseline (`RuleAnomalyDetector`)**: Precision `1.0000`, Recall `0.9333` (missed 6 subtle multi-metric anomalies), F1 `0.9655`, Median detection latency `0.0011 ms`.
- **Outstanding:** Live LLM API evaluation (`LLM_API_KEY` not configured).


## Phase 6: Self-Heal Dashboard — Completed & Verified
- Implemented `/dashboard` UI (`backend/dashboard/static/index.html`) and `/dashboard/api/*` (`backend/dashboard/router.py`), mounted in `backend/api_gateway/main.py` and packaged in `backend/api_gateway/Dockerfile`.
- Configured `compose.yaml` (`api-gateway` env vars `JWT_SECRET_KEY`, `PROMETHEUS_URL`, `SERVICE_API_KEY`).
- Enforces JWT auth, `X-Tenant-ID` tenant isolation (rejecting cross-tenant header spoofing), server-side policy bounds (`max_retries <= 2`, `max_replicas <= 5`, `30 <= cooldown_seconds <= 3600`, risk-table pair validation), audit logging, and real DB/Prometheus/health data.
- Tests (`tests/test_dashboard.py`): `4 passed` (`test_dashboard_html_and_auth_required`, `test_dashboard_overview_and_tenant_isolation`, `test_dashboard_policy_limits_enforced_and_logged`, `test_dashboard_decision_approve_reject_and_escalation_actions`).

## Phase 7: Complete System Testing — Completed & Verified
- Implemented repeatable 12-scenario end-to-end validation framework (`backend/recovery_intelligence/system_validation.py`) and automated suite (`tests/test_system_e2e.py`).
- Covers: individual service failure, simultaneous failures, high latency/errors/resource exhaustion, worker crash & backlog, Kafka lag/interruption, DB failure & saturation, external integration failure, repeated incidents & failed recoveries, unsafe/impossible recovery rejection, insufficient evidence/invalid LLM escalation, expired/reused/invalidated approvals, and concurrent recovery lock + kill switch safeguards.
- Enforces strict testing isolation (`APP_ENV` production guard, automatic environment restoration after every scenario, abort on unhealthy restoration).
- Measured validation run (`python -m backend.recovery_intelligence.system_validation`): `12/12` scenarios passed, `0` false/unnecessary recoveries.
- Full pytest suite: `81 passed in 72.59s`.
- Docker Compose & Kind verified: `alembic upgrade head` applied through `0009_anomaly_and_policy`; `/dashboard` and `/health/ready` verified live.

## Final Phase 5–7 Audit Fixes — Verified
- **Worker autonomy:** `background-job-worker` scaled to `replicas: 2` in `k8s/services/background-job-service.yaml`; `DEFAULT_AUTONOMOUS_PAIRS` restricted strictly to `("worker_or_process_crash", "restart_pod", "background-job-worker")` with `dependencies_healthy` and `>=1` healthy replica remaining (`KubernetesRecoveryClient.restart_pod` targets unready/crash-looping pods first).
- **LLM & rules:** Unavailable/timed-out/invalid LLM triggers escalation by default (`source="llm"`), with rule-based recovery (`recommender_source="rule_based"`) permitted ONLY for the `background-job-worker` `restart_pod` case.
- **Dashboard & safeguards:** `execute_dashboard_decision` enforces tenant `AutonomyPolicyRecord` (`kill_switch`, tightened `PolicyConfig`); `run_autonomous_recovery` preserves `denied`/`rejected`/`skipped` status.
- **Tests:** Full pytest suite `84 passed in 73.69s`; `system_validation` `12/12` scenarios passed.
- **Live LLM Evaluation:** **NOT VERIFIED** (`LLM_API_KEY` not configured in `.env`).

## Final Audit Hardening (0010_audit_hardening) — Verified
- **Worker identity & pod safety:** Per-replica worker heartbeats (`HOSTNAME`/`PID` in Redis set + TTL keys); separate `background-job-worker` vs `background-job-service` incident detection; `KubernetesRecoveryClient.restart_pod()` refuses to delete healthy pods, deletes only confirmed unready/crash-looping pods, and waits for old pod disappearance.
- **Safety & authorization:** `0010_audit_hardening` migration adds `tenant_id` to `recovery_authorizations`, `processing_claim_owner`/`processing_claimed_at` to `incident_records`, and `notification_claimed_at`/`notification_retry_count` to `escalation_records`. Atomic expired target lock re-acquire (`expires_at <= now`), missing dependency evidence treated as unhealthy, idempotent decision reuse, and atomic escalation notification claim/retry.
- **Dashboard & tenant isolation:** Strict JWT-only tenant identity (no header override, no `tenant_id IS NULL` leakage), tenant `AutonomyPolicyRecord` enforced at execution time, `escHtml()` XSS escaping across all dashboard tables, and escalation resolution blocked (`409`) without verified recovery.
- **Deployment & tests:** Added `recovery-coordinator` to `compose.yaml`; `86 passed` in pytest; `alembic upgrade head` verified at `0010_audit_hardening (head)` on both Docker Compose and Kind; live Kind `KubernetesRecoveryClient` confirmed refusing healthy pod deletion and reading per-replica Redis heartbeats.

## Final Focused Pass (0011_tenant_membership) — Verified
- **Kubernetes pod safety & heartbeats:** `k8s_client.py` ignores historical `restart_count > 0` alone, verifies Deployment/namespace/ReplicaSet ownership, refuses healthy or ambiguous targets, waits for old pod disappearance and replacement readiness; `health.py`/`worker.py` use Redis ZSET + TTL heartbeats with graceful cleanup, stale rollout pruning, `degraded` partial-capacity preservation, and `redis_unavailable` handling.
- **Dependency evidence & tenant isolation:** `evidence.py` collects real `postgres_healthy`, `redis_healthy`, `kafka_healthy`, `db_connections_pct`, and `worker_heartbeats_healthy`; missing/stale dependency evidence blocks autonomy. `auth_service` stores `users.tenant_id` (migration `0011_tenant_membership`) and embeds `tenant_id` in JWTs; dashboard requires verified `tenant_id` claim + DB membership check; empty tenant allowlist denies autonomy.
- **Incident leases, verification & XSS:** `RecoveryCoordinator.run_once()` uses atomic `processing_claim_owner`/`processing_claimed_at` leases with expired-lease recovery; `escalation.py` sets `notification_status="unconfigured"` rather than cross-tenant default recipients; dashboard `index.html` uses safe DOM construction (`textContent`) instead of `innerHTML` interpolation.
- **Verification:** `88 passed` in pytest; `alembic upgrade head` at `0011_tenant_membership (head)` on Compose and Kind; live Kind E2E worker recovery test passed (`Deleted confirmed unhealthy pod self-heal/background-job-worker-87554f56d-2sgv6`, replacement `background-job-worker-87554f56d-fb666` ready & heartbeating, `app_verification.status == "passed"`, incident `resolved`). Live LLM evaluation: **NOT VERIFIED** (`LLM_API_KEY` unset).

## Showcase Release — Completed & Verified
- **Control Plane Dashboard (`backend/dashboard/static/index.html`, `backend/dashboard/router.py`)**: Upgraded to an 8-view dark-mode SRE Control Plane (Overview, Services, Incidents, Recovery Intelligence, Recovery History `/dashboard/api/history`, Escalations, Autonomy Policies, and Recovery Lab `/dashboard/api/lab/{status,trigger,restore}`) using safe DOM construction (`createElement`/`textContent`), JWT auth, and server-side `users.tenant_id` verification.
- **Tests**: Full pytest suite `91 passed in 101.08s` (including `test_dashboard_history_and_recovery_lab`).
- **Docs**: Updated `README.md` with architecture, prerequisites, Compose/Kind setup, migrations, showcase operator setup, and troubleshooting.

## Final Audit & Canary Verification — Verified
- **Worker crash simulation (`backend/background_job_service/worker.py`, `backend/observability/health.py`)**: `crash` simulation now stops heartbeats (`expire_worker_heartbeat`) and Kafka polling on the targeted worker instance (`target_pod`).
- **Evidence & diagnosis (`backend/recovery_intelligence/evidence.py`, `recommender.py`)**: `evidence_fingerprint()` includes `postgres_healthy`, `redis_healthy`, `kafka_healthy`, and `worker_heartbeats_healthy`; `recommend_with_rules()` diagnoses `worker_or_process_crash` -> `restart_pod` from `worker_heartbeats`.
- **Canary job verification & inconclusive escalation (`backend/recovery_intelligence/service.py`, `verifier.py`)**: `background-job-worker` recovery submits a real `service_health_check` job via PostgreSQL + Kafka and verifies completion without duplicate execution; `inconclusive` verification escalates instead of resolving.
- **Compose & API Gateway (`compose.yaml`)**: Added `LLM_API_KEY`, `LLM_API_URL`, `LLM_MODEL`, `AUTONOMY_ENABLED`, `AUTONOMOUS_ENABLED_PAIRS`, `RECOVERY_KILL_SWITCH` to `api-gateway`.
- **Tests**: Full pytest suite `92 passed in 112.45s`.

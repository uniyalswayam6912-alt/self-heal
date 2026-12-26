import logging
import os

import httpx

logger = logging.getLogger(__name__)

SERVICE_HEALTH_URLS = {
    "api-gateway": os.getenv("API_GATEWAY_URL", "http://api-gateway:8000").rstrip("/") + "/health/live",
    "auth-service": os.getenv("AUTH_SERVICE_URL", "http://auth-service:8000").rstrip("/") + "/health/ready",
    "project-task-service": os.getenv("PROJECT_TASK_SERVICE_URL", "http://project-task-service:8000").rstrip("/") + "/health/ready",
    "background-job-service": os.getenv("BACKGROUND_JOB_SERVICE_URL", "http://background-job-service:8000").rstrip("/") + "/health/ready",
    "notification-service": os.getenv("NOTIFICATION_SERVICE_URL", "http://notification-service:8000").rstrip("/") + "/health/ready",
    "integration-service": os.getenv("INTEGRATION_SERVICE_URL", "http://integration-service:8000").rstrip("/") + "/health/ready",
}


def verify_service_health(
    service_name: str,
    k8s_client,
    timeout_seconds: int = 60,
) -> tuple[bool, str]:
    """Verify Kubernetes Deployment readiness and HTTP health endpoint."""
    ready = k8s_client.wait_for_deployment_ready(
        service_name,
        timeout_seconds=timeout_seconds,
    )
    if not ready:
        return False, f"Deployment {service_name} did not become ready within {timeout_seconds}s"

    health_url = SERVICE_HEALTH_URLS.get(service_name)
    if not health_url:
        # Background worker/scheduler deployments have no HTTP port; K8s readiness is sufficient.
        return True, f"Deployment {service_name} pods are ready"

    try:
        with httpx.Client(timeout=5.0) as client:
            resp = client.get(health_url)
        if resp.status_code == 200:
            return True, f"Deployment ready and {health_url} returned 200"
        return False, f"Deployment ready but {health_url} returned HTTP {resp.status_code}"
    except httpx.RequestError as exc:
        logger.warning("Health verification request failed for %s: %s", service_name, exc)
        return False, f"Health probe failed for {service_name}: {type(exc).__name__}"

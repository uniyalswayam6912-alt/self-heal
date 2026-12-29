import logging
import os
import time
from datetime import datetime, timezone

from kubernetes import client, config
from kubernetes.config.config_exception import ConfigException

logger = logging.getLogger(__name__)


class KubernetesRecoveryClient:
    def __init__(self, namespace: str | None = None):
        self.namespace = namespace or os.getenv("K8S_NAMESPACE", "self-heal")
        self._apps_v1 = None
        self._core_v1 = None

    def _ensure_clients(self) -> None:
        if self._apps_v1 is not None and self._core_v1 is not None:
            return
        try:
            config.load_incluster_config()
        except ConfigException:
            config.load_kube_config()
        self._apps_v1 = client.AppsV1Api()
        self._core_v1 = client.CoreV1Api()

    def restart_deployment(self, deployment_name: str) -> str:
        self._ensure_clients()
        now_iso = datetime.now(timezone.utc).isoformat()
        body = {
            "spec": {
                "template": {
                    "metadata": {
                        "annotations": {
                            "kubectl.kubernetes.io/restartedAt": now_iso,
                        }
                    }
                }
            }
        }
        self._apps_v1.patch_namespaced_deployment(
            name=deployment_name,
            namespace=self.namespace,
            body=body,
        )
        logger.info("Triggered rollout restart for deployment %s/%s", self.namespace, deployment_name)
        return f"deployment/{deployment_name}"

    def restart_pod(self, deployment_name: str, stale_instances: list[str] | None = None) -> str:
        self._ensure_clients()
        pods = self._core_v1.list_namespaced_pod(
            namespace=self.namespace,
            label_selector=f"app={deployment_name}",
        )
        if not pods.items:
            raise RuntimeError(f"No pods found for app={deployment_name} in namespace {self.namespace}")

        stale_set = set(stale_instances or [])

        def _is_unhealthy(pod) -> tuple[bool, int]:
            pod_name = getattr(getattr(pod, "metadata", None), "name", "")
            statuses = getattr(getattr(pod, "status", None), "container_statuses", None) or []
            unready = any(not getattr(cs, "ready", True) for cs in statuses)
            restarts = sum(int(getattr(cs, "restart_count", 0) or 0) for cs in statuses)
            crashloop = any(
                getattr(getattr(getattr(cs, "state", None), "waiting", None), "reason", "") == "CrashLoopBackOff"
                for cs in statuses
            )
            stale_hb = pod_name in stale_set
            return (unready or crashloop or restarts > 0 or stale_hb), restarts

        unhealthy_candidates = []
        for pod in pods.items:
            bad, restarts = _is_unhealthy(pod)
            if bad:
                unhealthy_candidates.append((restarts, pod))

        if not unhealthy_candidates:
            raise RuntimeError(
                f"No confirmed unhealthy pod found for app={deployment_name}; refusing to delete a healthy pod"
            )

        unhealthy_candidates.sort(key=lambda item: item[0], reverse=True)
        target_pod = unhealthy_candidates[0][1].metadata.name
        self._core_v1.delete_namespaced_pod(
            name=target_pod,
            namespace=self.namespace,
        )
        logger.info("Deleted confirmed unhealthy pod %s/%s for recovery", self.namespace, target_pod)

        # Wait for the old pod to disappear before verifying replacement readiness.
        deadline = time.time() + 30
        while time.time() < deadline:
            current = self._core_v1.list_namespaced_pod(
                namespace=self.namespace,
                label_selector=f"app={deployment_name}",
            )
            names = {getattr(getattr(p, "metadata", None), "name", "") for p in current.items}
            if target_pod not in names:
                break
            time.sleep(1.0)

        return f"pod/{target_pod}"

    def scale_deployment(self, deployment_name: str, replicas: int) -> str:
        self._ensure_clients()
        body = {"spec": {"replicas": replicas}}
        self._apps_v1.patch_namespaced_deployment_scale(
            name=deployment_name,
            namespace=self.namespace,
            body=body,
        )
        logger.info("Scaled deployment %s/%s to %s replicas", self.namespace, deployment_name, replicas)
        return f"deployment/{deployment_name} (replicas={replicas})"

    def get_deployment_replicas(self, deployment_name: str) -> int:
        self._ensure_clients()
        dep = self._apps_v1.read_namespaced_deployment(
            name=deployment_name,
            namespace=self.namespace,
        )
        return int(dep.spec.replicas or 1)

    def wait_for_deployment_ready(
        self,
        deployment_name: str,
        timeout_seconds: int = 60,
        poll_interval: float = 2.0,
    ) -> bool:
        self._ensure_clients()
        deadline = time.time() + timeout_seconds
        while time.time() < deadline:
            dep = self._apps_v1.read_namespaced_deployment(
                name=deployment_name,
                namespace=self.namespace,
            )
            desired = int(dep.spec.replicas or 1)
            ready = int(dep.status.ready_replicas or 0)
            updated = int(dep.status.updated_replicas or 0)
            available = int(dep.status.available_replicas or 0)
            if (
                dep.status.observed_generation == dep.metadata.generation
                and ready >= desired
                and updated >= desired
                and available >= desired
            ):
                return True
            time.sleep(poll_interval)
        return False

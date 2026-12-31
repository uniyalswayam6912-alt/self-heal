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
            self._apps_v1 = client.AppsV1Api()
            self._core_v1 = client.CoreV1Api()
            return
        except ConfigException:
            pass

        kubeconfig_path = (os.getenv("KUBECONFIG") or "").strip() or None
        cfg = client.Configuration()
        config.load_kube_config(config_file=kubeconfig_path, client_configuration=cfg)

        # When running inside a Docker container on Docker Desktop, 127.0.0.1/localhost
        # in host kubeconfig refers to the container loopback rather than the host Kind port.
        in_container = os.path.exists("/.dockerenv")
        host_alias = os.getenv("K8S_HOST_ALIAS", "host.docker.internal").strip()
        if in_container and cfg.host and host_alias:
            for local_prefix in ("https://127.0.0.1:", "https://localhost:"):
                if cfg.host.startswith(local_prefix):
                    cfg.host = cfg.host.replace(local_prefix, f"https://{host_alias}:", 1)
                    if not getattr(cfg, "tls_server_name", None):
                        cfg.tls_server_name = "localhost"
                    break

        api_client = client.ApiClient(cfg)
        self._apps_v1 = client.AppsV1Api(api_client)
        self._core_v1 = client.CoreV1Api(api_client)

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

    def restart_pod(
        self,
        deployment_name: str,
        stale_instances: list[str] | None = None,
        timeout_seconds: int = 60,
    ) -> str:
        self._ensure_clients()
        dep = self._apps_v1.read_namespaced_deployment(
            name=deployment_name,
            namespace=self.namespace,
        )
        match_labels = (getattr(getattr(dep, "spec", None), "selector", None) and dep.spec.selector.match_labels) or {
            "app": deployment_name
        }
        label_selector = ",".join(f"{k}={v}" for k, v in sorted(match_labels.items()))

        pods = self._core_v1.list_namespaced_pod(
            namespace=self.namespace,
            label_selector=label_selector,
        )
        if not pods.items:
            raise RuntimeError(f"No pods found for {label_selector} in namespace {self.namespace}")

        stale_set = set(stale_instances or [])
        unhealthy_waiting_reasons = {
            "CrashLoopBackOff",
            "ImagePullBackOff",
            "ErrImagePull",
            "CreateContainerConfigError",
        }

        def _belongs_to_deployment(pod) -> bool:
            meta = getattr(pod, "metadata", None)
            pod_ns = getattr(meta, "namespace", None)
            if pod_ns and pod_ns != self.namespace:
                return False
            if getattr(meta, "deletion_timestamp", None) is not None:
                return False
            owners = getattr(meta, "owner_references", None) or []
            if owners:
                return any(
                    getattr(o, "kind", "") == "ReplicaSet"
                    and str(getattr(o, "name", "")).startswith(f"{deployment_name}-")
                    for o in owners
                )
            return True

        def _is_currently_unhealthy(pod) -> bool:
            meta = getattr(pod, "metadata", None)
            pod_name = getattr(meta, "name", "")
            pod_uid = getattr(meta, "uid", "")
            pod_ip = getattr(getattr(pod, "status", None), "pod_ip", "")
            statuses = getattr(getattr(pod, "status", None), "container_statuses", None) or []
            unready = any(not getattr(cs, "ready", True) for cs in statuses)
            waiting_bad = any(
                getattr(getattr(getattr(cs, "state", None), "waiting", None), "reason", "")
                in unhealthy_waiting_reasons
                for cs in statuses
            )
            terminated_bad = any(
                getattr(getattr(getattr(cs, "state", None), "terminated", None), "exit_code", 0) not in (0, None)
                for cs in statuses
            )
            stale_hb = bool({pod_name, pod_uid, pod_ip} & stale_set - {""})
            # Historical restart_count > 0 alone is NEVER treated as current failure.
            return unready or waiting_bad or terminated_bad or stale_hb

        owned_pods = [p for p in pods.items if _belongs_to_deployment(p)]
        unhealthy_candidates = [p for p in owned_pods if _is_currently_unhealthy(p)]

        if not unhealthy_candidates:
            if stale_set:
                raise RuntimeError(
                    f"Stale worker instance(s) {sorted(stale_set)} do not match any Kubernetes pod in {self.namespace}/{deployment_name}; refusing to delete a healthy pod"
                )
            raise RuntimeError(
                f"No confirmed unhealthy pod found for {deployment_name}; refusing to delete a healthy pod"
            )
        if len(unhealthy_candidates) > 1:
            raise RuntimeError(
                f"Ambiguous pod target for {deployment_name} ({len(unhealthy_candidates)} candidates); refusing pod deletion"
            )

        target_pod = unhealthy_candidates[0].metadata.name
        self._core_v1.delete_namespaced_pod(
            name=target_pod,
            namespace=self.namespace,
        )
        logger.info("Deleted confirmed unhealthy pod %s/%s for recovery", self.namespace, target_pod)

        # 1. Wait for the old pod to disappear.
        disappeared = False
        deadline = time.time() + min(timeout_seconds, 45)
        while time.time() < deadline:
            current = self._core_v1.list_namespaced_pod(
                namespace=self.namespace,
                label_selector=label_selector,
            )
            names = {getattr(getattr(p, "metadata", None), "name", "") for p in current.items}
            if target_pod not in names:
                disappeared = True
                break
            time.sleep(1.0)

        if not disappeared:
            raise RuntimeError(f"Deleted pod {target_pod} did not disappear within timeout")

        # 2. Confirm replacement pod becomes ready.
        if not self.wait_for_deployment_ready(deployment_name, timeout_seconds=timeout_seconds):
            raise RuntimeError(f"Replacement pod for {deployment_name} did not become ready within {timeout_seconds}s")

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

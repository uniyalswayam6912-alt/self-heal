import logging
import os
import time
from typing import Callable

import redis
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from backend.failure_simulator.simulator import get_active_simulation

logger = logging.getLogger(__name__)

WORKER_HEARTBEAT_PREFIX = "selfheal:worker:heartbeat:"


def check_postgres(session_factory) -> str:
    pg_sim = get_active_simulation("postgres")
    if pg_sim is not None and pg_sim.get("failure_type") == "connection_failure":
        logger.error("PostgreSQL readiness check failed due to active failure simulation")
        return "unhealthy"

    db = session_factory()
    try:
        db.execute(text("SELECT 1"))
        return "healthy"
    except SQLAlchemyError:
        logger.exception("PostgreSQL readiness check failed")
        return "unhealthy"
    finally:
        db.close()


def check_redis() -> str:
    redis_url = os.getenv("REDIS_URL", "").strip()
    if not redis_url:
        return "not_configured"

    client = None
    try:
        client = redis.from_url(redis_url, socket_connect_timeout=2, socket_timeout=2)
        return "healthy" if client.ping() else "unhealthy"
    except Exception:
        logger.warning("Redis readiness check failed", exc_info=True)
        return "unhealthy"
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def get_worker_instance_id(instance_id: str | None = None) -> str:
    if instance_id and instance_id.strip():
        return instance_id.strip()
    pod_name = (os.getenv("POD_NAME") or "").strip()
    if pod_name:
        return pod_name
    host = (os.getenv("HOSTNAME") or "").strip()
    if host:
        return host
    import socket
    return f"{socket.gethostname()}-{os.getpid()}"


def record_worker_heartbeat(
    worker_name: str,
    ttl_seconds: int = 30,
    instance_id: str | None = None,
) -> None:
    redis_url = os.getenv("REDIS_URL", "").strip()
    if not redis_url:
        return
    inst = get_worker_instance_id(instance_id)
    now_ts = time.time()
    client = None
    try:
        client = redis.from_url(redis_url, socket_connect_timeout=2, socket_timeout=2, decode_responses=True)
        zkey = f"{WORKER_HEARTBEAT_PREFIX}zinstances:{worker_name}"
        client.zadd(zkey, {inst: now_ts})
        client.setex(f"{WORKER_HEARTBEAT_PREFIX}{worker_name}:{inst}", ttl_seconds, str(int(now_ts)))
    except Exception:
        logger.debug("Failed to record worker heartbeat for %s:%s", worker_name, inst, exc_info=True)
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def remove_worker_heartbeat(worker_name: str, instance_id: str | None = None) -> None:
    redis_url = os.getenv("REDIS_URL", "").strip()
    if not redis_url:
        return
    inst = get_worker_instance_id(instance_id)
    client = None
    try:
        client = redis.from_url(redis_url, socket_connect_timeout=2, socket_timeout=2, decode_responses=True)
        client.zrem(f"{WORKER_HEARTBEAT_PREFIX}zinstances:{worker_name}", inst)
        client.delete(f"{WORKER_HEARTBEAT_PREFIX}{worker_name}:{inst}")
    except Exception:
        logger.debug("Failed to remove worker heartbeat for %s:%s", worker_name, inst, exc_info=True)
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def expire_worker_heartbeat(worker_name: str, instance_id: str | None = None) -> None:
    """Delete the TTL key while keeping instance registered so it is immediately detected as stale."""
    redis_url = os.getenv("REDIS_URL", "").strip()
    if not redis_url:
        return
    inst = get_worker_instance_id(instance_id)
    client = None
    try:
        client = redis.from_url(redis_url, socket_connect_timeout=2, socket_timeout=2, decode_responses=True)
        client.delete(f"{WORKER_HEARTBEAT_PREFIX}{worker_name}:{inst}")
    except Exception:
        logger.debug("Failed to expire worker heartbeat for %s:%s", worker_name, inst, exc_info=True)
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def check_worker_heartbeats(worker_name: str, cleanup_after_seconds: int = 180) -> dict:
    redis_url = os.getenv("REDIS_URL", "").strip()
    if not redis_url:
        return {"status": "not_configured", "healthy_workers": [], "stale_workers": []}
    now_ts = time.time()
    client = None
    try:
        client = redis.from_url(redis_url, socket_connect_timeout=2, socket_timeout=2, decode_responses=True)
        zkey = f"{WORKER_HEARTBEAT_PREFIX}zinstances:{worker_name}"
        # Prune rolled-out / long-gone instances so old pods never permanently degrade readiness.
        client.zremrangebyscore(zkey, "-inf", now_ts - cleanup_after_seconds)
        instances = sorted(client.zrange(zkey, 0, -1) or [])
        if not instances:
            return {"status": "starting", "healthy_workers": [], "stale_workers": []}
        healthy: list[str] = []
        stale: list[str] = []
        for inst in instances:
            if client.get(f"{WORKER_HEARTBEAT_PREFIX}{worker_name}:{inst}") is not None:
                healthy.append(inst)
            else:
                stale.append(inst)
        if healthy and not stale:
            status = "healthy"
        elif healthy and stale:
            status = "degraded"
        else:
            status = "unhealthy"
        return {"status": status, "healthy_workers": healthy, "stale_workers": stale}
    except Exception:
        logger.warning("Worker heartbeat check unavailable (Redis outage) for %s", worker_name, exc_info=True)
        return {"status": "redis_unavailable", "healthy_workers": [], "stale_workers": []}
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def check_worker_heartbeat(worker_name: str) -> str:
    res = check_worker_heartbeats(worker_name)
    # Partial failure ("degraded") preserves healthy remaining capacity; Redis outage/startup does not falsely mark crashed.
    if res["status"] in {"healthy", "degraded", "starting"}:
        return "healthy"
    if res["status"] == "redis_unavailable":
        return "unknown"
    return res["status"]


def build_readiness_payload(
    service_name: str,
    checks: dict[str, Callable[[], str]],
) -> tuple[bool, dict]:
    dependencies: dict[str, str] = {}
    ready = True

    for name, check_fn in checks.items():
        result = check_fn()
        dependencies[name] = result
        if result == "unhealthy":
            ready = False

    return ready, {
        "service": service_name,
        "status": "ready" if ready else "not_ready",
        "dependencies": dependencies,
    }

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


def record_worker_heartbeat(
    worker_name: str,
    ttl_seconds: int = 30,
    instance_id: str | None = None,
) -> None:
    redis_url = os.getenv("REDIS_URL", "").strip()
    if not redis_url:
        return
    inst = (instance_id or os.getenv("HOSTNAME") or f"pid-{os.getpid()}").strip()
    client = None
    try:
        client = redis.from_url(redis_url, socket_connect_timeout=2, socket_timeout=2, decode_responses=True)
        client.sadd(f"{WORKER_HEARTBEAT_PREFIX}instances:{worker_name}", inst)
        client.setex(f"{WORKER_HEARTBEAT_PREFIX}{worker_name}:{inst}", ttl_seconds, str(int(time.time())))
    except Exception:
        logger.debug("Failed to record worker heartbeat for %s:%s", worker_name, inst, exc_info=True)
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def check_worker_heartbeats(worker_name: str) -> dict:
    redis_url = os.getenv("REDIS_URL", "").strip()
    if not redis_url:
        return {"status": "not_configured", "healthy_workers": [], "stale_workers": []}
    client = None
    try:
        client = redis.from_url(redis_url, socket_connect_timeout=2, socket_timeout=2, decode_responses=True)
        instances = sorted(client.smembers(f"{WORKER_HEARTBEAT_PREFIX}instances:{worker_name}") or [])
        if not instances:
            return {"status": "unhealthy", "healthy_workers": [], "stale_workers": ["no_registered_workers"]}
        healthy: list[str] = []
        stale: list[str] = []
        for inst in instances:
            if client.get(f"{WORKER_HEARTBEAT_PREFIX}{worker_name}:{inst}") is not None:
                healthy.append(inst)
            else:
                stale.append(inst)
        status = "healthy" if (healthy and not stale) else "unhealthy"
        return {"status": status, "healthy_workers": healthy, "stale_workers": stale}
    except Exception:
        logger.warning("Worker heartbeat check failed for %s", worker_name, exc_info=True)
        return {"status": "unhealthy", "healthy_workers": [], "stale_workers": ["redis_error"]}
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def check_worker_heartbeat(worker_name: str) -> str:
    return check_worker_heartbeats(worker_name)["status"]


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

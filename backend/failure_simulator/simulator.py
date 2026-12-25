import json
import logging
import os
import threading
import time
from datetime import datetime, timedelta, timezone

import redis
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.observability.incidents import IncidentRecord

logger = logging.getLogger(__name__)

SIMULATION_KEY_PREFIX = "selfheal:sim:"
ALLOWED_ENVIRONMENTS = {"development", "dev", "test", "testing"}
ALLOWED_TARGETS = {
    "api-gateway",
    "background-job-worker",
    "kafka",
    "postgres",
    "integration-service",
}
ALLOWED_FAILURE_TYPES = {
    "api-gateway": {"latency", "http_500", "http_503"},
    "background-job-worker": {"pause", "crash"},
    "kafka": {"interrupt_consumption"},
    "postgres": {"connection_failure"},
    "integration-service": {"timeout", "http_429", "http_500"},
}

_MEM_LOCK = threading.Lock()
_MEM_STORE: dict[str, tuple[dict, float]] = {}
_DEFAULT_SESSION_FACTORY = None


def _get_default_session_factory():
    global _DEFAULT_SESSION_FACTORY
    if _DEFAULT_SESSION_FACTORY is None:
        db_url = os.getenv("DATABASE_URL", "").strip()
        if db_url:
            engine = create_engine(db_url, pool_pre_ping=True)
            _DEFAULT_SESSION_FACTORY = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    return _DEFAULT_SESSION_FACTORY


def _resolve_incident(incident_id: int | None, session_factory=None) -> None:
    if incident_id is None:
        return
    factory = session_factory or _get_default_session_factory()
    if factory is None:
        return
    now = datetime.now(timezone.utc)
    db = factory()
    try:
        incident = db.get(IncidentRecord, incident_id)
        if incident is not None and incident.status != "resolved":
            incident.status = "resolved"
            incident.resolved_at = now
            db.commit()
    except Exception:
        db.rollback()
        logger.warning("Failed to resolve incident %s", incident_id, exc_info=True)
    finally:
        db.close()


def is_simulation_allowed() -> bool:
    enabled = os.getenv("FAILURE_SIMULATION_ENABLED", "false").strip().lower() == "true"
    env = os.getenv("APP_ENV", "development").strip().lower()
    return enabled and env in ALLOWED_ENVIRONMENTS


def assert_simulation_allowed() -> None:
    env = os.getenv("APP_ENV", "development").strip().lower()
    if env not in ALLOWED_ENVIRONMENTS:
        raise PermissionError(f"Failure simulation is forbidden in environment '{env}'")
    if os.getenv("FAILURE_SIMULATION_ENABLED", "false").strip().lower() != "true":
        raise PermissionError("Failure simulation is disabled (set FAILURE_SIMULATION_ENABLED=true)")


def _get_redis_client():
    redis_url = os.getenv("REDIS_URL", "").strip()
    if not redis_url:
        return None
    return redis.from_url(redis_url, socket_connect_timeout=1, socket_timeout=1, decode_responses=True)


def _set_state(target: str, state: dict, ttl_seconds: int) -> None:
    client = _get_redis_client()
    if client is not None:
        try:
            # Keep key beyond duration_seconds so expiry can still resolve the IncidentRecord.
            client.setex(f"{SIMULATION_KEY_PREFIX}{target}", ttl_seconds + 3600, json.dumps(state))
            return
        except Exception:
            logger.warning("Redis unavailable for simulation state; using memory fallback", exc_info=True)
        finally:
            try:
                client.close()
            except Exception:
                pass

    with _MEM_LOCK:
        _MEM_STORE[target] = (state, time.time() + ttl_seconds)


def _delete_state(target: str) -> None:
    client = _get_redis_client()
    if client is not None:
        try:
            client.delete(f"{SIMULATION_KEY_PREFIX}{target}")
        except Exception:
            logger.warning("Failed deleting simulation state in Redis", exc_info=True)
        finally:
            try:
                client.close()
            except Exception:
                pass

    with _MEM_LOCK:
        _MEM_STORE.pop(target, None)


def get_active_simulation(target: str, session_factory=None) -> dict | None:
    if not is_simulation_allowed():
        return None

    client = _get_redis_client()
    if client is not None:
        try:
            raw = client.get(f"{SIMULATION_KEY_PREFIX}{target}")
            if raw:
                state = json.loads(raw)
                expires_at = datetime.fromisoformat(state["expires_at"])
                if datetime.now(timezone.utc) >= expires_at:
                    client.delete(f"{SIMULATION_KEY_PREFIX}{target}")
                    _resolve_incident(state.get("incident_id"), session_factory)
                    return None
                return state
            return None
        except Exception:
            logger.debug("Redis simulation lookup failed for %s", target, exc_info=True)
        finally:
            try:
                client.close()
            except Exception:
                pass

    expired_incident_id: int | None = None
    with _MEM_LOCK:
        entry = _MEM_STORE.get(target)
        if entry is None:
            return None
        state, expires_at = entry
        if time.time() >= expires_at:
            _MEM_STORE.pop(target, None)
            expired_incident_id = state.get("incident_id")
        else:
            return state

    _resolve_incident(expired_incident_id, session_factory)
    return None


def list_active_simulations() -> dict[str, dict]:
    active: dict[str, dict] = {}
    for target in ALLOWED_TARGETS:
        state = get_active_simulation(target)
        if state is not None:
            active[target] = state
    return active


def start_simulation(
    target_service: str,
    failure_type: str,
    duration_seconds: int = 30,
    params: dict | None = None,
    session_factory=None,
) -> dict:
    assert_simulation_allowed()

    if target_service not in ALLOWED_TARGETS:
        raise ValueError(f"Unsupported simulation target: {target_service}")
    if failure_type not in ALLOWED_FAILURE_TYPES[target_service]:
        raise ValueError(f"Unsupported failure_type '{failure_type}' for target '{target_service}'")
    if duration_seconds < 1 or duration_seconds > 300:
        raise ValueError("duration_seconds must be between 1 and 300")

    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(seconds=duration_seconds)

    incident_id: int | None = None
    if session_factory is not None:
        db = session_factory()
        try:
            incident = IncidentRecord(
                failure_type=f"sim:{failure_type}",
                severity="high",
                affected_service=target_service,
                status="open",
                description=json.dumps(
                    {
                        "simulated": True,
                        "duration_seconds": duration_seconds,
                        "params": params or {},
                    }
                ),
                detected_at=now,
            )
            db.add(incident)
            db.commit()
            db.refresh(incident)
            incident_id = incident.id
        finally:
            db.close()

    state = {
        "incident_id": incident_id,
        "target_service": target_service,
        "failure_type": failure_type,
        "params": params or {},
        "started_at": now.isoformat(),
        "expires_at": expires_at.isoformat(),
        "duration_seconds": duration_seconds,
        "status": "active",
    }
    _set_state(target_service, state, duration_seconds)
    logger.warning(
        "Started failure simulation: target=%s type=%s duration=%ss incident_id=%s",
        target_service,
        failure_type,
        duration_seconds,
        incident_id,
    )
    return state


def stop_simulation(target_service: str, session_factory=None) -> dict:
    assert_simulation_allowed()

    if target_service not in ALLOWED_TARGETS:
        raise ValueError(f"Unsupported simulation target: {target_service}")

    existing = get_active_simulation(target_service, session_factory)
    _delete_state(target_service)

    now = datetime.now(timezone.utc)
    incident_id = existing.get("incident_id") if existing else None
    _resolve_incident(incident_id, session_factory)

    logger.info("Stopped failure simulation: target=%s incident_id=%s", target_service, incident_id)
    return {
        "target_service": target_service,
        "incident_id": incident_id,
        "status": "stopped",
        "stopped_at": now.isoformat(),
    }


def clear_all_simulations(session_factory=None) -> list[dict]:
    results = []
    for target in sorted(ALLOWED_TARGETS):
        if get_active_simulation(target) is not None:
            results.append(stop_simulation(target, session_factory=session_factory))
    return results

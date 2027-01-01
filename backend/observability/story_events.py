"""Append-only, tenant-scoped, fail-safe event writer/reader for Live System Story."""

from __future__ import annotations

import logging
import re
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from backend.observability.incidents import SystemStoryEvent

logger = logging.getLogger(__name__)

_SECRET_PATTERN = re.compile(
    r"(?i)(bearer\s+[a-z0-9\-_\.]+|(?:password|secret|api[_-]?key|token)\s*[:=]\s*\S+)"
)


def sanitize_event_detail(detail: str | None, max_len: int = 500) -> str:
    if not detail:
        return ""
    cleaned = _SECRET_PATTERN.sub("[REDACTED]", str(detail))
    return cleaned.strip()[:max_len]


def emit_story_event(
    session_factory,
    *,
    tenant_id: str | None,
    node: str,
    event_type: str,
    status: str = "info",
    detail: str = "",
    incident_id: int | None = None,
    source: str | None = None,
    idempotency_key: str | None = None,
) -> int | None:
    """Append one story event. Never raises so event-write failures cannot affect recovery."""
    if session_factory is None:
        return None
    db = None
    try:
        db = session_factory()
        ev = SystemStoryEvent(
            tenant_id=(tenant_id or "default").strip()[:100],
            incident_id=incident_id,
            node=str(node or "system")[:100],
            event_type=str(event_type or "info")[:50],
            status=str(status or "info")[:30],
            source=(str(source)[:40] if source else None),
            detail=sanitize_event_detail(detail),
            idempotency_key=(str(idempotency_key)[:250] if idempotency_key else None),
        )
        db.add(ev)
        db.commit()
        db.refresh(ev)
        return ev.id
    except IntegrityError:
        if db is not None:
            try:
                db.rollback()
                if idempotency_key:
                    existing_id = db.scalar(
                        select(SystemStoryEvent.id).where(
                            SystemStoryEvent.idempotency_key == str(idempotency_key)[:250]
                        )
                    )
                    if existing_id is not None:
                        return existing_id
            except Exception:
                pass
    except Exception:
        logger.debug("Story event emit failed (non-fatal): %s/%s", node, event_type, exc_info=True)
        if db is not None:
            try:
                db.rollback()
            except Exception:
                pass
        return None
    finally:
        if db is not None:
            try:
                db.close()
            except Exception:
                pass


def list_story_events(
    session_factory,
    *,
    tenant_id: str,
    after_seq: int = 0,
    incident_id: int | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    """Return tenant-scoped story events strictly ordered by monotonic seq (id ASC)."""
    db = session_factory()
    try:
        stmt = select(SystemStoryEvent).where(
            SystemStoryEvent.tenant_id == tenant_id,
            SystemStoryEvent.id > max(0, int(after_seq)),
        )
        if incident_id is not None:
            stmt = stmt.where(SystemStoryEvent.incident_id == int(incident_id))
        bounded = max(1, min(int(limit), 500))
        if int(after_seq) <= 0:
            rows = list(reversed(db.scalars(stmt.order_by(SystemStoryEvent.id.desc()).limit(bounded)).all()))
        else:
            rows = db.scalars(stmt.order_by(SystemStoryEvent.id.asc()).limit(bounded)).all()
        return [
            {
                "seq": r.id,
                "timestamp": r.created_at.isoformat() if r.created_at else None,
                "incident_id": r.incident_id,
                "node": r.node,
                "type": r.event_type,
                "status": r.status,
                "source": r.source,
                "detail": r.detail,
            }
            for r in rows
        ]
    finally:
        db.close()

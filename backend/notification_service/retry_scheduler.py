import logging
import os
import threading
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from backend.notification_service.database import SessionLocal
from backend.notification_service.email_service import send_email
from backend.notification_service.messaging import publish_dead_letter_event
from backend.notification_service.models import Notification

logger = logging.getLogger(__name__)

RETRY_POLL_SECONDS = float(os.getenv("NOTIFICATION_RETRY_POLL_SECONDS", "2"))


def _safe_publish_dlq(notification: Notification) -> None:
    try:
        publish_dead_letter_event({
            "notification_id": notification.id,
            "event_id": notification.event_id,
            "user_id": notification.user_id,
            "recipient_email": notification.recipient_email,
            "title": notification.title,
            "message": notification.message,
            "retry_count": notification.retry_count,
            "error_message": notification.error_message,
        })
    except Exception:
        logger.exception("Failed to publish dead-letter event for notification %s", notification.id)


def process_retry_batch(session_factory=SessionLocal) -> int:
    """Process one batch of pending notifications due for SMTP retry."""
    db = session_factory()
    processed = 0

    try:
        now = datetime.now(timezone.utc)
        stmt = (
            select(Notification)
            .where(
                Notification.delivery_status == "pending",
                Notification.next_retry_at.is_not(None),
                Notification.next_retry_at <= now,
                Notification.recipient_email.is_not(None),
            )
            .order_by(Notification.next_retry_at)
        )
        if db.bind is not None and db.bind.dialect.name == "postgresql":
            stmt = stmt.with_for_update(skip_locked=True)

        notifications = db.scalars(stmt).all()

        for notification in notifications:
            try:
                send_email(
                    recipient=notification.recipient_email,
                    subject=notification.title,
                    body=notification.message,
                )
                notification.delivery_status = "delivered"
                notification.next_retry_at = None
                notification.error_message = None
                db.commit()
                processed += 1

            except Exception as error:
                notification.retry_count += 1
                notification.error_message = str(error)[:2000]

                if notification.retry_count < notification.max_retries:
                    delay = 2 ** notification.retry_count
                    notification.next_retry_at = (
                        datetime.now(timezone.utc) + timedelta(seconds=delay)
                    )
                    db.commit()
                    logger.warning(
                        "Notification %s scheduled for retry %s/%s in %ss",
                        notification.id,
                        notification.retry_count,
                        notification.max_retries,
                        delay,
                    )
                else:
                    notification.delivery_status = "failed"
                    notification.next_retry_at = None
                    db.commit()
                    logger.error(
                        "Notification %s permanently failed after %s attempt(s)",
                        notification.id,
                        notification.retry_count,
                    )
                    _safe_publish_dlq(notification)

                processed += 1

    except Exception:
        db.rollback()
        logger.exception("Notification retry scheduler error")
    finally:
        db.close()

    return processed


def retry_failed_notifications(stop_event: threading.Event | None = None) -> None:
    logger.info("Notification retry scheduler started")
    while stop_event is None or not stop_event.is_set():
        process_retry_batch()
        if stop_event is not None:
            stop_event.wait(RETRY_POLL_SECONDS)
        else:
            time.sleep(RETRY_POLL_SECONDS)

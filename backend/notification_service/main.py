import json
import logging
import os
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, EmailStr, Field, field_validator
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from backend.notification_service.auth import AuthContext, get_auth_context
from backend.notification_service.database import Base, SessionLocal, engine
from backend.notification_service.email_service import send_email
from backend.notification_service.messaging import (
    create_notification_consumer,
    is_kafka_healthy,
    publish_dead_letter_event,
)
from backend.notification_service.models import Notification
from backend.notification_service.retry_scheduler import retry_failed_notifications
from backend.failure_simulator.simulator import get_active_simulation
from backend.observability.health import build_readiness_payload, check_postgres, check_redis
from backend.observability.logging import RequestLoggingMiddleware, configure_logging
from backend.observability.metrics import (
    MetricsMiddleware,
    build_metrics_response,
    update_kafka_consumer_lag,
)

configure_logging("notification-service")
logger = logging.getLogger(__name__)


def get_allowed_origins() -> list[str]:
    raw = os.getenv("ALLOWED_ORIGINS", "")
    return [origin.strip() for origin in raw.split(",") if origin.strip()]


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


def _attempt_initial_delivery(db: Session, notification: Notification) -> Notification:
    if not notification.recipient_email:
        notification.delivery_status = "delivered"
        notification.next_retry_at = None
        notification.error_message = None
        db.commit()
        db.refresh(notification)
        return notification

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
        db.refresh(notification)
        return notification

    except Exception as error:
        notification_id = notification.id
        db.rollback()
        persisted = db.get(Notification, notification_id)
        if persisted is None:
            raise

        persisted.retry_count += 1
        persisted.error_message = str(error)[:2000]

        if persisted.retry_count < persisted.max_retries:
            delay = 2 ** persisted.retry_count
            persisted.delivery_status = "pending"
            persisted.next_retry_at = datetime.now(timezone.utc) + timedelta(seconds=delay)
            db.commit()
            db.refresh(persisted)
            logger.warning(
                "Notification %s initial delivery failed; retry %s/%s in %ss",
                persisted.id,
                persisted.retry_count,
                persisted.max_retries,
                delay,
            )
            return persisted

        persisted.delivery_status = "failed"
        persisted.next_retry_at = None
        db.commit()
        db.refresh(persisted)
        logger.error(
            "Notification %s permanently failed after %s attempt(s)",
            persisted.id,
            persisted.retry_count,
        )
        _safe_publish_dlq(persisted)
        return persisted


def process_kafka_notification_event(
    event: dict,
    event_id: str,
    session_factory=SessionLocal,
) -> str:
    """Persist and attempt delivery for a single Kafka notification event.

    Returns one of: 'delivered', 'retry_scheduled', 'failed', or 'duplicate'.
    """
    user_id = int(event["user_id"])
    title = str(event["title"]).strip()
    message = str(event["message"]).strip()
    recipient_email = event.get("recipient_email")

    if not title or not message:
        raise ValueError("Notification event requires non-empty 'title' and 'message'")

    db = session_factory()
    try:
        existing = db.scalar(
            select(Notification).where(Notification.event_id == event_id)
        )
        if existing is not None:
            logger.info("Skipping duplicate notification event %s", event_id)
            return "duplicate"

        notification = Notification(
            event_id=event_id,
            user_id=user_id,
            recipient_email=str(recipient_email).strip() if recipient_email else None,
            title=title[:200],
            message=message,
            delivery_status="pending",
        )
        db.add(notification)
        try:
            db.commit()
            db.refresh(notification)
        except IntegrityError:
            db.rollback()
            logger.info("Skipping duplicate notification event %s (race)", event_id)
            return "duplicate"

        result = _attempt_initial_delivery(db, notification)
        if result.delivery_status == "delivered":
            return "delivered"
        if result.delivery_status == "failed":
            return "failed"
        return "retry_scheduled"

    finally:
        db.close()


def notification_event_listener(stop_event: threading.Event | None = None) -> None:
    while stop_event is None or not stop_event.is_set():
        consumer = None
        try:
            consumer = create_notification_consumer()
            logger.info("Notification Kafka listener connected")

            while stop_event is None or not stop_event.is_set():
                kafka_sim = get_active_simulation("kafka")
                if kafka_sim is not None and kafka_sim.get("failure_type") == "interrupt_consumption":
                    logger.warning("Notification Kafka consumption interrupted due to active failure simulation")
                    time.sleep(1)
                    continue

                try:
                    records = consumer.poll(timeout_ms=1000)
                except Exception:
                    logger.exception("Error polling Kafka notification-events")
                    time.sleep(2)
                    break

                for _tp, messages in records.items():
                    for kafka_message in messages:
                        try:
                            event = json.loads(kafka_message.value)
                            if not isinstance(event, dict):
                                raise ValueError("Event payload must be a JSON object")
                            event_id = str(
                                event.get("event_id")
                                or f"kafka-{kafka_message.topic}-{kafka_message.partition}-{kafka_message.offset}"
                            )
                        except (ValueError, TypeError):
                            logger.error(
                                "Discarding malformed notification event at offset %s",
                                kafka_message.offset,
                            )
                            consumer.commit()
                            continue

                        try:
                            process_kafka_notification_event(event, event_id)
                            consumer.commit()
                        except (KeyError, ValueError, TypeError):
                            logger.error(
                                "Discarding invalid notification event %s missing required fields",
                                event_id,
                            )
                            consumer.commit()
                        except Exception:
                            logger.exception(
                                "Transient failure handling notification event %s; will retry",
                                event_id,
                            )
                            time.sleep(2)
                            break

        except Exception:
            logger.exception("Notification Kafka consumer connection failed; retrying in 5s")
            if stop_event is not None:
                stop_event.wait(5)
            else:
                time.sleep(5)
        finally:
            if consumer is not None:
                try:
                    consumer.close()
                except Exception:
                    pass


@asynccontextmanager
async def lifespan(app: FastAPI):
    if os.getenv("AUTO_CREATE_TABLES", "false").lower() == "true":
        Base.metadata.create_all(bind=engine)

    stop_event = threading.Event()
    if os.getenv("ENABLE_NOTIFICATION_WORKERS", "true").lower() == "true":
        listener_thread = threading.Thread(
            target=notification_event_listener,
            args=(stop_event,),
            daemon=True,
        )
        listener_thread.start()

        retry_thread = threading.Thread(
            target=retry_failed_notifications,
            args=(stop_event,),
            daemon=True,
        )
        retry_thread.start()
        app.state.listener_thread = listener_thread
        app.state.retry_thread = retry_thread

    try:
        yield
    finally:
        stop_event.set()


app = FastAPI(
    title="Self-Heal Notification Service",
    version="0.2.0",
    lifespan=lifespan,
)

allowed_origins = get_allowed_origins()
if allowed_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

app.add_middleware(MetricsMiddleware, service_name="notification-service")
app.add_middleware(RequestLoggingMiddleware, service_name="notification-service")


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def ensure_user_access(target_user_id: int, auth: AuthContext) -> None:
    if auth.is_service:
        return
    if target_user_id != auth.user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have access to this notification",
        )


class NotificationCreate(BaseModel):
    user_id: int | None = None
    recipient_email: EmailStr | None = None
    title: str = Field(min_length=1, max_length=200)
    message: str = Field(min_length=1)

    @field_validator("title", "message")
    @classmethod
    def strip_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field cannot be blank")
        return cleaned


class NotificationResponse(BaseModel):
    id: int
    user_id: int
    recipient_email: str | None
    title: str
    message: str
    is_read: bool
    delivery_status: str
    retry_count: int
    max_retries: int
    next_retry_at: datetime | None
    error_message: str | None
    created_at: datetime


def build_notification_response(notification: Notification) -> NotificationResponse:
    return NotificationResponse(
        id=notification.id,
        user_id=notification.user_id,
        recipient_email=notification.recipient_email,
        title=notification.title,
        message=notification.message,
        is_read=notification.is_read,
        delivery_status=notification.delivery_status,
        retry_count=notification.retry_count,
        max_retries=notification.max_retries,
        next_retry_at=notification.next_retry_at,
        error_message=notification.error_message,
        created_at=notification.created_at,
    )


@app.get("/health")
def health_check(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
        db_status = "healthy"
    except SQLAlchemyError:
        logger.exception("Database health check failed")
        db_status = "unhealthy"

    kafka_status = "healthy" if is_kafka_healthy() else "unhealthy"
    overall_healthy = db_status == "healthy" and kafka_status == "healthy"

    content = {
        "service": "notification-service",
        "status": "healthy" if overall_healthy else "unhealthy",
        "dependencies": {
            "database": db_status,
            "kafka": kafka_status,
        },
    }

    if not overall_healthy:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content=content,
        )

    return content


@app.get("/health/live")
def liveness_check():
    return {"service": "notification-service", "status": "alive"}


def _check_notification_workers() -> str:
    if os.getenv("ENABLE_NOTIFICATION_WORKERS", "true").lower() != "true":
        return "disabled"
    listener = getattr(app.state, "listener_thread", None)
    retry = getattr(app.state, "retry_thread", None)
    if listener is not None and listener.is_alive() and retry is not None and retry.is_alive():
        return "healthy"
    return "unhealthy"


@app.get("/health/ready")
def readiness_check():
    ready, payload = build_readiness_payload(
        "notification-service",
        {
            "database": lambda: check_postgres(SessionLocal),
            "redis": check_redis,
            "kafka": lambda: "healthy" if is_kafka_healthy() else "unhealthy",
            "workers": _check_notification_workers,
        },
    )
    if not ready:
        return JSONResponse(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content=payload)
    return payload


@app.get("/metrics")
def metrics():
    return build_metrics_response(
        "notification-service",
        extra_collector=lambda: update_kafka_consumer_lag(
            "notification-service",
            "notification-events",
            "notification-service",
        ),
    )


@app.post(
    "/notifications",
    response_model=NotificationResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_notification(
    request: NotificationCreate,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(get_auth_context),
):
    if auth.is_service:
        if request.user_id is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="user_id is required for service requests",
            )
        target_user_id = request.user_id
    else:
        target_user_id = request.user_id if request.user_id is not None else auth.user_id
        ensure_user_access(target_user_id, auth)

    notification = Notification(
        user_id=target_user_id,
        recipient_email=str(request.recipient_email) if request.recipient_email else None,
        title=request.title,
        message=request.message,
        delivery_status="pending",
    )

    db.add(notification)
    try:
        db.commit()
        db.refresh(notification)
    except SQLAlchemyError:
        db.rollback()
        logger.exception("Failed to create notification")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to create notification",
        )

    notification = _attempt_initial_delivery(db, notification)
    return build_notification_response(notification)


@app.get(
    "/notifications",
    response_model=list[NotificationResponse],
)
def list_my_notifications(
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(get_auth_context),
):
    query = select(Notification).order_by(Notification.created_at.desc())
    if not auth.is_service:
        query = query.where(Notification.user_id == auth.user_id)
    notifications = db.scalars(query).all()
    return [build_notification_response(n) for n in notifications]


@app.get(
    "/notifications/user/{user_id}",
    response_model=list[NotificationResponse],
)
def get_user_notifications(
    user_id: int,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(get_auth_context),
):
    ensure_user_access(user_id, auth)

    notifications = db.scalars(
        select(Notification)
        .where(Notification.user_id == user_id)
        .order_by(Notification.created_at.desc())
    ).all()

    return [build_notification_response(n) for n in notifications]


@app.get(
    "/notifications/{notification_id}",
    response_model=NotificationResponse,
)
def get_notification(
    notification_id: int,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(get_auth_context),
):
    notification = db.get(Notification, notification_id)

    if notification is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Notification not found",
        )

    ensure_user_access(notification.user_id, auth)
    return build_notification_response(notification)


@app.patch("/notifications/{notification_id}/read", response_model=NotificationResponse)
def mark_notification_as_read(
    notification_id: int,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(get_auth_context),
):
    notification = db.get(Notification, notification_id)

    if notification is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Notification not found",
        )

    ensure_user_access(notification.user_id, auth)
    notification.is_read = True

    try:
        db.commit()
        db.refresh(notification)
    except SQLAlchemyError:
        db.rollback()
        logger.exception("Failed to mark notification %s as read", notification_id)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to update notification",
        )

    return build_notification_response(notification)


@app.patch("/notifications/{notification_id}/unread", response_model=NotificationResponse)
def mark_notification_as_unread(
    notification_id: int,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(get_auth_context),
):
    notification = db.get(Notification, notification_id)

    if notification is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Notification not found",
        )

    ensure_user_access(notification.user_id, auth)
    notification.is_read = False

    try:
        db.commit()
        db.refresh(notification)
    except SQLAlchemyError:
        db.rollback()
        logger.exception("Failed to mark notification %s as unread", notification_id)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to update notification",
        )

    return build_notification_response(notification)

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from backend.notification_service.database import SessionLocal
from backend.notification_service.email_service import send_email
from backend.notification_service.main import app, process_kafka_notification_event
from backend.notification_service.models import Notification
from backend.notification_service.retry_scheduler import process_retry_batch
from tests.conftest import auth_headers


def test_notifications_auth_ownership_and_in_app_delivery():
    user_a = auth_headers(user_id=101, email="a@example.com")
    user_b = auth_headers(user_id=202, email="b@example.com")

    with TestClient(app) as client:
        assert client.get("/notifications").status_code == 401

        res = client.post(
            "/notifications",
            json={"title": "Welcome", "message": "Hello world"},
            headers=user_a,
        )
        assert res.status_code == 201
        data = res.json()
        nid = data["id"]
        assert data["delivery_status"] == "delivered"
        assert data["is_read"] is False

        # Ownership checks
        assert client.get(f"/notifications/{nid}", headers=user_b).status_code == 403
        assert client.get("/notifications/user/101", headers=user_b).status_code == 403
        assert client.patch(f"/notifications/{nid}/read", headers=user_b).status_code == 403

        # Read / unread toggle
        assert client.patch(f"/notifications/{nid}/read", headers=user_a).json()["is_read"] is True
        assert client.patch(f"/notifications/{nid}/unread", headers=user_a).json()["is_read"] is False


def test_create_notification_email_failure_schedules_retry_instead_of_500():
    user_a = auth_headers(user_id=101, email="a@example.com")

    with (
        patch("backend.notification_service.main.send_email", side_effect=RuntimeError("SMTP connection failed")),
        TestClient(app) as client,
    ):
        res = client.post(
            "/notifications",
            json={"recipient_email": "a@example.com", "title": "Alert", "message": "Disk full"},
            headers=user_a,
        )

    assert res.status_code == 201
    body = res.json()
    assert body["delivery_status"] == "pending"
    assert body["retry_count"] == 1
    assert body["next_retry_at"] is not None
    assert "SMTP" in body["error_message"]


def test_kafka_listener_deduplicates_events_and_handles_delivery():
    event = {
        "user_id": 10,
        "recipient_email": "dev@example.com",
        "title": "Job done",
        "message": "Completed",
    }

    with patch("backend.notification_service.main.send_email") as mock_send:
        assert process_kafka_notification_event(event, "evt-123", session_factory=SessionLocal) == "delivered"
        assert process_kafka_notification_event(event, "evt-123", session_factory=SessionLocal) == "duplicate"
        assert mock_send.call_count == 1

    db = SessionLocal()
    try:
        rows = db.query(Notification).all()
        assert len(rows) == 1
        assert rows[0].delivery_status == "delivered"
    finally:
        db.close()


def test_retry_scheduler_delivers_or_publishes_dlq_on_permanent_failure():
    db = SessionLocal()
    try:
        n1 = Notification(
            user_id=1,
            recipient_email="ok@example.com",
            title="Retry OK",
            message="Body",
            delivery_status="pending",
            retry_count=1,
            max_retries=3,
            next_retry_at=datetime.now(timezone.utc) - timedelta(seconds=5),
        )
        n2 = Notification(
            user_id=1,
            recipient_email="bad@example.com",
            title="Retry DLQ",
            message="Body",
            delivery_status="pending",
            retry_count=2,
            max_retries=3,
            next_retry_at=datetime.now(timezone.utc) - timedelta(seconds=5),
        )
        db.add_all([n1, n2])
        db.commit()
        n1_id, n2_id = n1.id, n2.id
    finally:
        db.close()

    def fake_send(recipient, subject, body):
        if recipient == "bad@example.com":
            raise RuntimeError("SMTP authentication failed")

    with (
        patch("backend.notification_service.retry_scheduler.send_email", side_effect=fake_send),
        patch("backend.notification_service.retry_scheduler.publish_dead_letter_event") as mock_dlq,
    ):
        assert process_retry_batch(session_factory=SessionLocal) == 2

    db = SessionLocal()
    try:
        r1 = db.get(Notification, n1_id)
        r2 = db.get(Notification, n2_id)
        assert r1.delivery_status == "delivered"
        assert r2.delivery_status == "failed"
        assert r2.retry_count == 3
        mock_dlq.assert_called_once()
        assert mock_dlq.call_args.args[0]["notification_id"] == n2_id
    finally:
        db.close()


def test_send_email_missing_credentials_and_smtp_ssl(monkeypatch):
    monkeypatch.delenv("SMTP_USER", raising=False)
    monkeypatch.delenv("SMTP_PASSWORD", raising=False)
    with pytest.raises(ValueError, match="not configured"):
        send_email("to@example.com", "Sub", "Body")

    monkeypatch.setenv("SMTP_HOST", "smtp.example.com")
    monkeypatch.setenv("SMTP_PORT", "465")
    monkeypatch.setenv("SMTP_USER", "sender@example.com")
    monkeypatch.setenv("SMTP_PASSWORD", "super-secret-password")

    mock_server = MagicMock()
    with patch("backend.notification_service.email_service.smtplib.SMTP_SSL") as mock_ssl:
        mock_ssl.return_value.__enter__.return_value = mock_server
        send_email("to@example.com", "Sub", "Body")
        mock_server.login.assert_called_once_with("sender@example.com", "super-secret-password")
        mock_server.send_message.assert_called_once()

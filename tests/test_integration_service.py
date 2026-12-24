import hashlib
import hmac
import json
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from backend.integration_service.api_client import get_retry_delay, send_api_request_with_retry
from backend.integration_service.database import SessionLocal
from backend.integration_service.main import app
from backend.integration_service.models import Integration
from backend.integration_service.security import decrypt_credential
from backend.integration_service.webhook_service import verify_webhook_signature
from tests.conftest import auth_headers


def test_integrations_auth_ownership_and_credential_encryption():
    user_a = auth_headers(user_id=1, email="a@example.com")
    user_b = auth_headers(user_id=2, email="b@example.com")

    with TestClient(app) as client:
        assert client.get("/integrations").status_code == 401

        create = client.post(
            "/integrations",
            json={"name": "GitHub", "platform": "github", "base_url": "https://api.github.com"},
            headers=user_a,
        )
        assert create.status_code == 201
        iid = create.json()["id"]

        # Ownership isolation
        assert client.get(f"/integrations/{iid}", headers=user_b).status_code == 403
        assert client.delete(f"/integrations/{iid}", headers=user_b).status_code == 403

        # Store encrypted credentials
        cred_res = client.patch(
            f"/integrations/{iid}/credentials",
            json={
                "api_key": "raw-api-key-123",
                "webhook_secret": "raw-wh-secret-456",
                "oauth_client_secret": "raw-oauth-secret-789",
            },
            headers=user_a,
        )
        assert cred_res.status_code == 200
        assert "raw-api-key-123" not in cred_res.text

        # Response never exposes credentials
        fetched = client.get(f"/integrations/{iid}", headers=user_a).json()
        assert "api_key" not in fetched
        assert "webhook_secret" not in fetched
        assert "oauth_client_secret" not in fetched

    db = SessionLocal()
    try:
        integ = db.get(Integration, iid)
        assert integ.api_key != "raw-api-key-123"
        assert integ.webhook_secret != "raw-wh-secret-456"
        assert decrypt_credential(integ.api_key) == "raw-api-key-123"
        assert decrypt_credential(integ.webhook_secret) == "raw-wh-secret-456"
        assert decrypt_credential(integ.oauth_client_secret) == "raw-oauth-secret-789"
    finally:
        db.close()


def test_webhook_signature_verification_and_kafka_publishing():
    user_a = auth_headers(user_id=1, email="a@example.com")
    secret = "my-webhook-secret"
    payload_bytes = json.dumps({"event": "push"}).encode("utf-8")
    valid_sig = hmac.new(secret.encode(), payload_bytes, hashlib.sha256).hexdigest()

    with TestClient(app) as client:
        iid = client.post(
            "/integrations",
            json={"name": "GH", "platform": "github", "base_url": "https://api.github.com"},
            headers=user_a,
        ).json()["id"]
        client.patch(f"/integrations/{iid}/credentials", json={"webhook_secret": secret}, headers=user_a)
        client.patch(f"/integrations/{iid}/connect", headers=user_a)

        # Missing signature
        assert client.post("/webhooks/github", content=payload_bytes).status_code == 401

        # Invalid signature
        assert client.post(
            "/webhooks/github",
            content=payload_bytes,
            headers={"X-Webhook-Signature": "deadbeef"},
        ).status_code == 401

        # Valid signature (with sha256= prefix too!)
        with patch("backend.integration_service.main.publish_webhook_event") as mock_pub:
            ok = client.post(
                "/webhooks/github",
                content=payload_bytes,
                headers={"X-Webhook-Signature": f"sha256={valid_sig}"},
            )
            assert ok.status_code == 200
            mock_pub.assert_called_once()

        # Malformed JSON with valid signature returns 400
        bad_bytes = b"{not-json"
        bad_sig = hmac.new(secret.encode(), bad_bytes, hashlib.sha256).hexdigest()
        bad = client.post(
            "/webhooks/github",
            content=bad_bytes,
            headers={"X-Webhook-Signature": bad_sig},
        )
        assert bad.status_code == 400

    assert verify_webhook_signature(payload_bytes, valid_sig, secret) is True
    assert verify_webhook_signature(payload_bytes, f"sha256={valid_sig}", secret) is True
    assert verify_webhook_signature(payload_bytes, "wrong", secret) is False


def test_retry_after_case_insensitive_and_429_retry():
    assert get_retry_delay({"retry-after": "5"}) == 5
    assert get_retry_delay({"Retry-After": "3"}) == 3
    assert get_retry_delay({}, default_delay=2) == 2

    responses = [
        {"status_code": 429, "success": False, "data": "rate limited", "headers": {"retry-after": "0"}, "response_time_ms": 10.0},
        {"status_code": 200, "success": True, "data": {"ok": True}, "headers": {}, "response_time_ms": 12.0},
    ]

    with (
        patch("backend.integration_service.api_client.send_api_request", side_effect=responses),
        patch("backend.integration_service.api_client.time.sleep") as mock_sleep,
    ):
        res = send_api_request_with_retry("https://example.org", "GET", "/items", max_retries=2)
        assert res["status_code"] == 200
        assert res["retry_count"] == 1
        mock_sleep.assert_called_once_with(0)


def test_oauth_token_refresh_on_401_and_monitoring_logs():
    user_a = auth_headers(user_id=1, email="a@example.com")

    with TestClient(app) as client:
        iid = client.post(
            "/integrations",
            json={"name": "OAuthApp", "platform": "custom", "base_url": "https://api.example.org"},
            headers=user_a,
        ).json()["id"]
        client.patch(
            f"/integrations/{iid}/credentials",
            json={
                "access_token": "expired-token",
                "refresh_token": "valid-refresh",
                "oauth_token_url": "https://auth.example.org/oauth/token",
                "oauth_client_id": "client-1",
                "oauth_client_secret": "client-secret",
            },
            headers=user_a,
        )
        client.patch(f"/integrations/{iid}/connect", headers=user_a)

        first = {"status_code": 401, "success": False, "data": "unauth", "headers": {}, "response_time_ms": 15.0, "retry_count": 0}
        second = {"status_code": 200, "success": True, "data": {"ok": True}, "headers": {}, "response_time_ms": 20.0}

        with (
            patch("backend.integration_service.main.send_api_request_with_retry", return_value=first),
            patch("backend.integration_service.main.refresh_oauth_token", return_value={"access_token": "new-access", "refresh_token": "new-refresh"}),
            patch("backend.integration_service.main.send_api_request", return_value=second),
        ):
            res = client.post(
                f"/integrations/{iid}/request?method=GET&endpoint=/data",
                headers=user_a,
            )
            assert res.status_code == 200
            assert res.json()["response"]["status_code"] == 200

        logs = client.get(f"/integrations/{iid}/logs", headers=user_a).json()
        assert len(logs) == 1
        assert logs[0]["success"] is True

        mon = client.get(f"/integrations/{iid}/monitoring", headers=user_a).json()
        assert mon["total_requests"] == 1
        assert mon["successful_requests"] == 1
        assert mon["failed_requests"] == 0
        assert mon["last_retry_count"] == 1

        # Reject absolute URL endpoint bypass
        bad_ep = client.post(
            f"/integrations/{iid}/request?method=GET&endpoint=https://evil.example/steal",
            headers=user_a,
        )
        assert bad_ep.status_code == 400

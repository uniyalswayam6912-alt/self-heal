import json
import logging
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Literal

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, HttpUrl, field_validator
from sqlalchemy import func, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.integration_service.api_client import (
    send_api_request,
    send_api_request_with_retry,
)
from backend.integration_service.auth import AuthContext, get_auth_context
from backend.integration_service.database import Base, SessionLocal, engine
from backend.integration_service.messaging import is_kafka_healthy, publish_webhook_event
from backend.integration_service.models import Integration, IntegrationLog
from backend.integration_service.oauth_service import refresh_oauth_token
from backend.integration_service.security import decrypt_credential, encrypt_credential
from backend.integration_service.webhook_service import verify_webhook_signature
from backend.observability.health import build_readiness_payload, check_postgres, check_redis
from backend.observability.logging import RequestLoggingMiddleware, configure_logging
from backend.observability.metrics import (
    EXTERNAL_API_DURATION_SECONDS,
    EXTERNAL_API_FAILURES_TOTAL,
    EXTERNAL_API_REQUESTS_TOTAL,
    MetricsMiddleware,
    build_metrics_response,
)

configure_logging("integration-service")
logger = logging.getLogger(__name__)


def get_allowed_origins() -> list[str]:
    raw = os.getenv("ALLOWED_ORIGINS", "")
    return [origin.strip() for origin in raw.split(",") if origin.strip()]


@asynccontextmanager
async def lifespan(app: FastAPI):
    if os.getenv("AUTO_CREATE_TABLES", "false").lower() == "true":
        Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(
    title="Self-Heal Integration Service",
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

app.add_middleware(MetricsMiddleware, service_name="integration-service")
app.add_middleware(RequestLoggingMiddleware, service_name="integration-service")


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def ensure_integration_access(integration: Integration, auth: AuthContext) -> None:
    if auth.is_service:
        return
    if integration.owner_id != auth.user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have access to this integration",
        )


def _get_owned_integration(
    db: Session,
    integration_id: int,
    auth: AuthContext,
) -> Integration:
    integration = db.get(Integration, integration_id)
    if integration is None:
        raise HTTPException(status_code=404, detail="Integration not found")
    ensure_integration_access(integration, auth)
    return integration


class IntegrationCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    platform: str = Field(min_length=1, max_length=100)
    base_url: HttpUrl

    @field_validator("name", "platform")
    @classmethod
    def strip_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field cannot be blank")
        return cleaned


class IntegrationCredentialsUpdate(BaseModel):
    api_key: str | None = None
    access_token: str | None = None
    refresh_token: str | None = None
    webhook_secret: str | None = None
    oauth_token_url: HttpUrl | None = None
    oauth_client_id: str | None = None
    oauth_client_secret: str | None = None


class IntegrationResponse(BaseModel):
    id: int
    owner_id: int | None
    name: str
    platform: str
    base_url: str
    status: str
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class IntegrationLogResponse(BaseModel):
    id: int
    integration_id: int
    method: str
    endpoint: str
    status_code: int | None
    response_time_ms: float | None
    success: bool
    error_message: str | None
    created_at: datetime

    model_config = {"from_attributes": True}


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
        "service": "integration-service",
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
    return {"service": "integration-service", "status": "alive"}


@app.get("/health/ready")
def readiness_check():
    ready, payload = build_readiness_payload(
        "integration-service",
        {
            "database": lambda: check_postgres(SessionLocal),
            "redis": check_redis,
            "kafka": lambda: "healthy" if is_kafka_healthy() else "unhealthy",
        },
    )
    if not ready:
        return JSONResponse(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content=payload)
    return payload


@app.get("/metrics")
def metrics():
    return build_metrics_response("integration-service")


@app.get("/simulation/probe")
def simulation_probe():
    """Lightweight probe endpoint used by Recovery Lab to emit real HTTP 429/500/504
    and external_api_failures_total metrics when an integration-service simulation is active."""
    from backend.failure_simulator.simulator import get_active_simulation

    sim = get_active_simulation("integration-service")
    if sim is not None:
        ftype = sim.get("failure_type")
        if ftype == "http_429":
            EXTERNAL_API_FAILURES_TOTAL.labels(
                service="integration-service",
                platform="external_api",
                reason="http_429",
            ).inc()
            retry_after = str(sim.get("params", {}).get("retry_after", 0))
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                headers={"Retry-After": retry_after},
                content={"detail": "Simulated external API rate limit (429)"},
            )
        if ftype == "http_500":
            EXTERNAL_API_FAILURES_TOTAL.labels(
                service="integration-service",
                platform="external_api",
                reason="http_500",
            ).inc()
            return JSONResponse(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                content={"detail": "Simulated external API server error (500)"},
            )
        if ftype == "timeout":
            EXTERNAL_API_FAILURES_TOTAL.labels(
                service="integration-service",
                platform="external_api",
                reason="timeout",
            ).inc()
            return JSONResponse(
                status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                content={"detail": "Simulated external API timeout"},
            )
    return {"service": "integration-service", "status": "ok"}


@app.post(
    "/integrations",
    response_model=IntegrationResponse,
    status_code=201,
)
def create_integration(
    request: IntegrationCreate,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(get_auth_context),
):
    integration = Integration(
        owner_id=auth.user_id,
        name=request.name,
        platform=request.platform,
        base_url=str(request.base_url),
        status="disconnected",
    )

    db.add(integration)
    try:
        db.commit()
        db.refresh(integration)
    except SQLAlchemyError:
        db.rollback()
        logger.exception("Failed to create integration")
        raise HTTPException(status_code=500, detail="Failed to create integration")

    return integration


@app.get(
    "/integrations",
    response_model=list[IntegrationResponse],
)
def get_integrations(
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(get_auth_context),
):
    query = select(Integration).order_by(Integration.created_at.desc())
    if not auth.is_service:
        query = query.where(Integration.owner_id == auth.user_id)
    return db.scalars(query).all()


@app.get("/integrations/{integration_id}", response_model=IntegrationResponse)
def get_integration(
    integration_id: int,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(get_auth_context),
):
    return _get_owned_integration(db, integration_id, auth)


@app.put("/integrations/{integration_id}", response_model=IntegrationResponse)
def update_integration(
    integration_id: int,
    request: IntegrationCreate,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(get_auth_context),
):
    integration = _get_owned_integration(db, integration_id, auth)

    integration.name = request.name
    integration.platform = request.platform
    integration.base_url = str(request.base_url)

    try:
        db.commit()
        db.refresh(integration)
    except SQLAlchemyError:
        db.rollback()
        logger.exception("Failed to update integration %s", integration_id)
        raise HTTPException(status_code=500, detail="Failed to update integration")

    return integration


@app.delete("/integrations/{integration_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_integration(
    integration_id: int,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(get_auth_context),
):
    integration = _get_owned_integration(db, integration_id, auth)

    try:
        db.delete(integration)
        db.commit()
    except SQLAlchemyError:
        db.rollback()
        logger.exception("Failed to delete integration %s", integration_id)
        raise HTTPException(status_code=500, detail="Failed to delete integration")

    return Response(status_code=status.HTTP_204_NO_CONTENT)


@app.patch("/integrations/{integration_id}/disconnect", response_model=IntegrationResponse)
def disconnect_integration(
    integration_id: int,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(get_auth_context),
):
    integration = _get_owned_integration(db, integration_id, auth)
    integration.status = "disconnected"

    db.commit()
    db.refresh(integration)
    return integration


@app.patch("/integrations/{integration_id}/connect", response_model=IntegrationResponse)
def connect_integration(
    integration_id: int,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(get_auth_context),
):
    integration = _get_owned_integration(db, integration_id, auth)
    integration.status = "connected"

    db.commit()
    db.refresh(integration)
    return integration


@app.post("/integrations/{integration_id}/check")
def check_integration_connection(
    integration_id: int,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(get_auth_context),
):
    integration = _get_owned_integration(db, integration_id, auth)

    try:
        response = send_api_request(
            base_url=integration.base_url,
            method="GET",
            endpoint="",
        )
    except httpx.TimeoutException:
        integration.status = "disconnected"
        integration.last_error = "Connection check timed out"
        integration.last_error_at = datetime.now(timezone.utc)
        db.add(
            IntegrationLog(
                integration_id=integration.id,
                method="GET",
                endpoint="/",
                success=False,
                error_message=integration.last_error,
            )
        )
        db.commit()
        raise HTTPException(status_code=504, detail="External API connection check timed out")
    except httpx.RequestError:
        integration.status = "disconnected"
        integration.last_error = "Connection check failed"
        integration.last_error_at = datetime.now(timezone.utc)
        db.add(
            IntegrationLog(
                integration_id=integration.id,
                method="GET",
                endpoint="/",
                success=False,
                error_message=integration.last_error,
            )
        )
        db.commit()
        raise HTTPException(status_code=502, detail="External API connection check failed")

    integration.status = "connected" if response["success"] else "disconnected"
    integration.last_response_time_ms = response["response_time_ms"]
    if response["success"]:
        integration.last_error = None
        integration.last_error_at = None
    else:
        integration.last_error = f"External API returned HTTP {response['status_code']}"
        integration.last_error_at = datetime.now(timezone.utc)

    db.add(
        IntegrationLog(
            integration_id=integration.id,
            method="GET",
            endpoint="/",
            status_code=response["status_code"],
            response_time_ms=response["response_time_ms"],
            success=response["success"],
            error_message=integration.last_error,
        )
    )
    db.commit()
    db.refresh(integration)

    return {
        "integration_id": integration.id,
        "platform": integration.platform,
        "status": integration.status,
        "response": response,
    }


@app.post("/integrations/{integration_id}/request")
def send_integration_request(
    integration_id: int,
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"],
    endpoint: str = Query(min_length=1, max_length=500),
    payload: dict | None = None,
    headers: dict | None = None,
    params: dict | None = None,
    timeout: float = Query(default=10.0, gt=0, le=60),
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(get_auth_context),
):
    integration = _get_owned_integration(db, integration_id, auth)

    if integration.status != "connected":
        raise HTTPException(
            status_code=400,
            detail="Integration is not connected",
        )

    try:
        request_headers = dict(headers or {})
        has_auth_header = any(k.lower() == "authorization" for k in request_headers)

        if not has_auth_header:
            if integration.api_key:
                request_headers["Authorization"] = (
                    f"Bearer {decrypt_credential(integration.api_key)}"
                )
            elif integration.access_token:
                request_headers["Authorization"] = (
                    f"Bearer {decrypt_credential(integration.access_token)}"
                )

        response = send_api_request_with_retry(
            base_url=integration.base_url,
            method=method,
            endpoint=endpoint,
            headers=request_headers,
            payload=payload,
            params=params,
            timeout=timeout,
        )

        if (
            response["status_code"] == 401
            and integration.access_token
            and integration.refresh_token
            and integration.oauth_token_url
            and integration.oauth_client_id
            and integration.oauth_client_secret
        ):
            token_response = refresh_oauth_token(
                token_url=integration.oauth_token_url,
                refresh_token=decrypt_credential(integration.refresh_token),
                client_id=integration.oauth_client_id,
                client_secret=decrypt_credential(integration.oauth_client_secret),
                timeout=timeout,
            )

            new_access_token = token_response.get("access_token")
            if not new_access_token:
                raise HTTPException(
                    status_code=502,
                    detail="OAuth provider did not return an access token",
                )

            integration.access_token = encrypt_credential(new_access_token)

            new_refresh_token = token_response.get("refresh_token")
            if new_refresh_token:
                integration.refresh_token = encrypt_credential(new_refresh_token)

            db.commit()

            request_headers["Authorization"] = f"Bearer {new_access_token}"
            retry_count_before = response.get("retry_count", 0)

            response = send_api_request(
                base_url=integration.base_url,
                method=method,
                endpoint=endpoint,
                headers=request_headers,
                payload=payload,
                params=params,
                timeout=timeout,
            )
            response["retry_count"] = retry_count_before + 1

        integration.last_response_time_ms = response["response_time_ms"]
        integration.last_retry_count = response.get("retry_count", 0)

        EXTERNAL_API_DURATION_SECONDS.labels(
            service="integration-service",
            platform=integration.platform,
        ).observe(response["response_time_ms"] / 1000.0)
        EXTERNAL_API_REQUESTS_TOTAL.labels(
            service="integration-service",
            platform=integration.platform,
            method=method,
            status_code=str(response["status_code"]),
            success=str(response["success"]).lower(),
        ).inc()

        if response["status_code"] == 429:
            integration.last_error = "External API rate limit exceeded"
            integration.last_error_at = datetime.now(timezone.utc)
            EXTERNAL_API_FAILURES_TOTAL.labels(
                service="integration-service",
                platform=integration.platform,
                reason="rate_limit",
            ).inc()
        elif not response["success"]:
            integration.last_error = f"External API returned HTTP {response['status_code']}"
            integration.last_error_at = datetime.now(timezone.utc)
            EXTERNAL_API_FAILURES_TOTAL.labels(
                service="integration-service",
                platform=integration.platform,
                reason=f"http_{response['status_code']}",
            ).inc()
        else:
            integration.last_error = None
            integration.last_error_at = None

        log = IntegrationLog(
            integration_id=integration.id,
            method=method,
            endpoint=endpoint,
            status_code=response["status_code"],
            response_time_ms=response["response_time_ms"],
            success=response["success"],
            error_message=integration.last_error,
        )

        db.add(log)
        db.commit()

        return {
            "integration_id": integration.id,
            "platform": integration.platform,
            "response": response,
        }

    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

    except httpx.TimeoutException as error:
        EXTERNAL_API_FAILURES_TOTAL.labels(
            service="integration-service",
            platform=integration.platform,
            reason="timeout",
        ).inc()
        db.rollback()
        integration = db.get(Integration, integration_id)
        if integration is not None:
            integration.last_error = "External API request timed out"
            integration.last_error_at = datetime.now(timezone.utc)
            integration.last_retry_count = getattr(error, "retry_count", 0)
            db.add(
                IntegrationLog(
                    integration_id=integration.id,
                    method=method,
                    endpoint=endpoint,
                    success=False,
                    error_message=integration.last_error,
                )
            )
            db.commit()

        raise HTTPException(status_code=504, detail="External API request timed out")

    except httpx.RequestError as error:
        EXTERNAL_API_FAILURES_TOTAL.labels(
            service="integration-service",
            platform=integration.platform,
            reason="connection_error",
        ).inc()
        db.rollback()
        integration = db.get(Integration, integration_id)
        if integration is not None:
            integration.last_error = "External API connection failed"
            integration.last_error_at = datetime.now(timezone.utc)
            integration.last_retry_count = getattr(error, "retry_count", 0)
            db.add(
                IntegrationLog(
                    integration_id=integration.id,
                    method=method,
                    endpoint=endpoint,
                    success=False,
                    error_message=integration.last_error,
                )
            )
            db.commit()

        raise HTTPException(status_code=502, detail="External API connection failed")

    except HTTPException:
        raise

    except Exception:
        db.rollback()
        logger.exception("External API request failed for integration %s", integration_id)
        raise HTTPException(status_code=502, detail="External API request failed")


@app.post("/webhooks/{platform}")
async def receive_webhook(
    platform: str,
    request: Request,
    db: Session = Depends(get_db),
):
    integrations = db.scalars(
        select(Integration).where(
            Integration.platform == platform,
            Integration.status == "connected",
        )
    ).all()

    if not integrations:
        raise HTTPException(
            status_code=404,
            detail="Connected integration not found",
        )

    configured = [i for i in integrations if i.webhook_secret]
    if not configured:
        raise HTTPException(
            status_code=400,
            detail="Webhook secret is not configured",
        )

    signature = request.headers.get("X-Webhook-Signature")
    if not signature:
        raise HTTPException(
            status_code=401,
            detail="Webhook signature is missing",
        )

    payload = await request.body()
    if not payload:
        raise HTTPException(
            status_code=400,
            detail="Webhook payload cannot be empty",
        )

    matched_integration: Integration | None = None
    for candidate in configured:
        try:
            secret = decrypt_credential(candidate.webhook_secret)
        except Exception:
            logger.error(
                "Failed to decrypt webhook secret for integration %s",
                candidate.id,
            )
            continue

        if verify_webhook_signature(
            payload=payload,
            signature=signature,
            secret=secret,
        ):
            matched_integration = candidate
            break

    if matched_integration is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid webhook signature",
        )

    try:
        event = json.loads(payload)
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail="Webhook payload must be valid JSON",
        )

    try:
        publish_webhook_event({
            "integration_id": matched_integration.id,
            "platform": matched_integration.platform,
            "event": event,
        })
    except Exception:
        logger.exception("Failed to publish webhook event for integration %s", matched_integration.id)
        raise HTTPException(
            status_code=503,
            detail="Failed to enqueue webhook event",
        )

    return {
        "message": "Webhook received successfully",
        "integration_id": matched_integration.id,
        "platform": matched_integration.platform,
        "event": event,
    }


@app.patch("/integrations/{integration_id}/credentials")
def update_integration_credentials(
    integration_id: int,
    request: IntegrationCredentialsUpdate,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(get_auth_context),
):
    integration = _get_owned_integration(db, integration_id, auth)

    if request.api_key is not None:
        integration.api_key = encrypt_credential(request.api_key)

    if request.access_token is not None:
        integration.access_token = encrypt_credential(request.access_token)

    if request.refresh_token is not None:
        integration.refresh_token = encrypt_credential(request.refresh_token)

    if request.webhook_secret is not None:
        integration.webhook_secret = encrypt_credential(request.webhook_secret)

    if request.oauth_token_url is not None:
        integration.oauth_token_url = str(request.oauth_token_url)

    if request.oauth_client_id is not None:
        integration.oauth_client_id = request.oauth_client_id

    if request.oauth_client_secret is not None:
        integration.oauth_client_secret = encrypt_credential(request.oauth_client_secret)

    try:
        db.commit()
        db.refresh(integration)
    except SQLAlchemyError:
        db.rollback()
        logger.exception("Failed to update credentials for integration %s", integration_id)
        raise HTTPException(status_code=500, detail="Failed to update credentials")

    return {
        "message": "Integration credentials updated successfully",
        "integration_id": integration.id,
    }


@app.post("/integrations/{integration_id}/refresh-token")
def refresh_integration_access_token(
    integration_id: int,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(get_auth_context),
):
    integration = _get_owned_integration(db, integration_id, auth)

    if not all([
        integration.oauth_token_url,
        integration.oauth_client_id,
        integration.oauth_client_secret,
        integration.refresh_token,
    ]):
        raise HTTPException(
            status_code=400,
            detail="OAuth configuration is incomplete",
        )

    try:
        token_response = refresh_oauth_token(
            token_url=integration.oauth_token_url,
            refresh_token=decrypt_credential(integration.refresh_token),
            client_id=integration.oauth_client_id,
            client_secret=decrypt_credential(integration.oauth_client_secret),
        )

        new_access_token = token_response.get("access_token")
        if not new_access_token:
            raise HTTPException(
                status_code=502,
                detail="OAuth provider did not return an access token",
            )

        integration.access_token = encrypt_credential(new_access_token)

        new_refresh_token = token_response.get("refresh_token")
        if new_refresh_token:
            integration.refresh_token = encrypt_credential(new_refresh_token)

        db.commit()

        return {
            "message": "OAuth access token refreshed successfully",
            "integration_id": integration.id,
        }

    except HTTPException:
        raise

    except Exception:
        db.rollback()
        logger.exception("OAuth token refresh failed for integration %s", integration_id)
        raise HTTPException(
            status_code=502,
            detail="OAuth token refresh failed",
        )


@app.get(
    "/integrations/{integration_id}/logs",
    response_model=list[IntegrationLogResponse],
)
def get_integration_logs(
    integration_id: int,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(get_auth_context),
):
    _get_owned_integration(db, integration_id, auth)

    return db.scalars(
        select(IntegrationLog)
        .where(IntegrationLog.integration_id == integration_id)
        .order_by(IntegrationLog.created_at.desc())
    ).all()


@app.get("/integrations/{integration_id}/monitoring")
def get_integration_monitoring(
    integration_id: int,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(get_auth_context),
):
    integration = _get_owned_integration(db, integration_id, auth)

    total_requests = db.scalar(
        select(func.count(IntegrationLog.id)).where(
            IntegrationLog.integration_id == integration_id
        )
    ) or 0

    successful_requests = db.scalar(
        select(func.count(IntegrationLog.id)).where(
            IntegrationLog.integration_id == integration_id,
            IntegrationLog.success.is_(True),
        )
    ) or 0

    failed_requests = db.scalar(
        select(func.count(IntegrationLog.id)).where(
            IntegrationLog.integration_id == integration_id,
            IntegrationLog.success.is_(False),
        )
    ) or 0

    return {
        "integration_id": integration.id,
        "platform": integration.platform,
        "connection_status": integration.status,
        "total_requests": total_requests,
        "successful_requests": successful_requests,
        "failed_requests": failed_requests,
        "last_response_time_ms": integration.last_response_time_ms,
        "last_error": integration.last_error,
        "last_error_at": integration.last_error_at,
        "last_retry_count": integration.last_retry_count,
    }

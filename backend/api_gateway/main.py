import asyncio
import os
from contextlib import asynccontextmanager

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.dashboard.router import (
    DashboardUser,
    get_dashboard_user,
    router as dashboard_router,
)
from backend.failure_simulator.simulator import (
    get_active_simulation,
    list_active_simulations,
    start_simulation,
    stop_simulation,
)

from backend.observability.health import build_readiness_payload, check_redis
from backend.observability.logging import (
    RequestLoggingMiddleware,
    configure_logging,
    request_id_ctx,
)
from backend.observability.metrics import MetricsMiddleware, build_metrics_response

configure_logging("api-gateway")

SERVICE_URLS = {
    "auth": os.getenv("AUTH_SERVICE_URL", "http://auth-service:8000").rstrip("/"),
    "projects": os.getenv("PROJECT_TASK_SERVICE_URL", "http://project-task-service:8000").rstrip("/"),
    "jobs": os.getenv("BACKGROUND_JOB_SERVICE_URL", "http://background-job-service:8000").rstrip("/"),
    "notifications": os.getenv("NOTIFICATION_SERVICE_URL", "http://notification-service:8000").rstrip("/"),
    "integrations": os.getenv("INTEGRATION_SERVICE_URL", "http://integration-service:8000").rstrip("/"),
}

# Maps gateway prefix -> upstream root prefixes that should NOT have the gateway prefix prepended twice.
# This preserves backward compatibility for callers using /projects/projects as well as /projects.
DIRECT_SUBPATHS = {
    "auth": {"health", "register", "login", "me"},
    "projects": {"health", "projects", "tasks"},
    "jobs": {"health", "jobs"},
    "notifications": {"health", "notifications"},
    "integrations": {"health", "integrations", "webhooks"},
}

DEFAULT_ROOT_PATHS = {
    "auth": "",
    "projects": "projects",
    "jobs": "jobs",
    "notifications": "notifications",
    "integrations": "integrations",
}

GATEWAY_TIMEOUT_SECONDS = float(os.getenv("GATEWAY_TIMEOUT_SECONDS", "15.0"))

FORWARDED_METHODS = [
    "GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"
]

HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-encoding",
    "content-length",
}


def get_allowed_origins() -> list[str]:
    raw = os.getenv("ALLOWED_ORIGINS", "")
    return [origin.strip() for origin in raw.split(",") if origin.strip()]


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.http_client = httpx.AsyncClient(
        timeout=GATEWAY_TIMEOUT_SECONDS,
        follow_redirects=False,
    )
    try:
        yield
    finally:
        await app.state.http_client.aclose()


app = FastAPI(
    title="Self-Heal API Gateway",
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

app.add_middleware(MetricsMiddleware, service_name="api-gateway")
app.add_middleware(RequestLoggingMiddleware, service_name="api-gateway")
app.include_router(dashboard_router)


def resolve_target_path(service: str, path: str) -> str:
    clean_path = path.lstrip("/")

    if not clean_path:
        return DEFAULT_ROOT_PATHS.get(service, "")

    if service == "auth":
        return clean_path

    first_segment = clean_path.split("/", 1)[0]
    if first_segment in DIRECT_SUBPATHS.get(service, set()):
        return clean_path

    default_root = DEFAULT_ROOT_PATHS.get(service, "")
    if default_root:
        return f"{default_root}/{clean_path}"
    return clean_path


@app.get("/health")
def health_check():
    return {
        "service": "api-gateway",
        "status": "healthy",
        "routes": list(SERVICE_URLS.keys()),
    }


@app.get("/health/live")
def liveness_check():
    return {"service": "api-gateway", "status": "alive"}


@app.get("/health/ready")
def readiness_check():
    ready, payload = build_readiness_payload(
        "api-gateway",
        {"redis": check_redis},
    )
    if not ready:
        return JSONResponse(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content=payload)
    return payload


@app.get("/metrics")
def metrics():
    return build_metrics_response("api-gateway")


_SIM_SESSION_FACTORY = None


def _get_sim_session_factory():
    global _SIM_SESSION_FACTORY
    if _SIM_SESSION_FACTORY is None:
        db_url = os.getenv("DATABASE_URL", "").strip()
        if db_url:
            engine = create_engine(db_url, pool_pre_ping=True)
            _SIM_SESSION_FACTORY = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    return _SIM_SESSION_FACTORY


class SimulationStartRequest(BaseModel):
    target_service: str
    failure_type: str
    duration_seconds: int = Field(default=30, ge=1, le=300)
    params: dict | None = None


class SimulationStopRequest(BaseModel):
    target_service: str


@app.get("/simulations")
def get_simulations():
    return {"active": list_active_simulations()}


@app.post("/simulations/start")
def start_failure_simulation(
    request: SimulationStartRequest,
    user: DashboardUser = Depends(get_dashboard_user),
):
    try:
        return start_simulation(
            target_service=request.target_service,
            failure_type=request.failure_type,
            duration_seconds=request.duration_seconds,
            params=request.params,
            session_factory=_get_sim_session_factory(),
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@app.post("/simulations/stop")
def stop_failure_simulation(
    request: SimulationStopRequest,
    user: DashboardUser = Depends(get_dashboard_user),
):
    try:
        return stop_simulation(
            target_service=request.target_service,
            session_factory=_get_sim_session_factory(),
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


async def forward_request(
    service: str,
    path: str,
    request: Request,
) -> Response:
    service_url = SERVICE_URLS.get(service)

    if service_url is None:
        return JSONResponse(
            status_code=404,
            content={
                "detail": "Unknown service",
                "service": service,
            },
        )

    sim = get_active_simulation("api-gateway")
    if sim is not None:
        ftype = sim.get("failure_type")
        if ftype == "latency":
            delay_ms = float(sim.get("params", {}).get("latency_ms", 1500))
            await asyncio.sleep(min(max(delay_ms, 0.0) / 1000.0, 10.0))
        elif ftype == "http_500":
            return JSONResponse(
                status_code=500,
                content={"detail": "Simulated API Gateway 500 error"},
            )
        elif ftype == "http_503":
            return JSONResponse(
                status_code=503,
                content={"detail": "Simulated API Gateway 503 service unavailable"},
            )

    target_path = resolve_target_path(service, path)
    target_url = f"{service_url}/{target_path}" if target_path else service_url

    headers = {
        key: value
        for key, value in request.headers.items()
        if key.lower() not in HOP_BY_HOP_HEADERS
        and key.lower() != "host"
    }
    req_id = request_id_ctx.get()
    if req_id and not any(k.lower() == "x-request-id" for k in headers):
        headers["X-Request-ID"] = req_id

    client: httpx.AsyncClient | None = getattr(request.app.state, "http_client", None)
    body = await request.body()

    try:
        if client is not None:
            upstream_response = await client.request(
                method=request.method,
                url=target_url,
                params=request.query_params,
                content=body,
                headers=headers,
            )
        else:
            async with httpx.AsyncClient(
                timeout=GATEWAY_TIMEOUT_SECONDS,
                follow_redirects=False,
            ) as temp_client:
                upstream_response = await temp_client.request(
                    method=request.method,
                    url=target_url,
                    params=request.query_params,
                    content=body,
                    headers=headers,
                )

    except httpx.TimeoutException:
        return JSONResponse(
            status_code=504,
            content={"detail": "Downstream service timed out"},
        )

    except httpx.RequestError:
        return JSONResponse(
            status_code=502,
            content={"detail": "Downstream service unavailable"},
        )

    response = Response(
        content=upstream_response.content,
        status_code=upstream_response.status_code,
    )

    for key, value in upstream_response.headers.multi_items():
        if key.lower() not in HOP_BY_HOP_HEADERS:
            response.headers.append(key, value)

    return response


@app.api_route(
    "/{service}",
    methods=FORWARDED_METHODS,
)
async def forward_root(service: str, request: Request):
    return await forward_request(service, "", request)


@app.api_route(
    "/{service}/{path:path}",
    methods=FORWARDED_METHODS,
)
async def forward_path(
    service: str,
    path: str,
    request: Request,
):
    return await forward_request(service, path, request)

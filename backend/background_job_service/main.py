import json
import logging
import os
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.background_job_service.auth import AuthContext, get_auth_context
from backend.background_job_service.database import Base, SessionLocal, engine
from backend.background_job_service.handlers import SUPPORTED_JOB_TYPES
from backend.background_job_service.messaging import (
    enqueue_job,
    is_kafka_healthy,
    publish_job_event,
)
from backend.background_job_service.models import Job
from backend.observability.health import (
    build_readiness_payload,
    check_postgres,
    check_redis,
    check_worker_heartbeat,
)
from backend.observability.logging import RequestLoggingMiddleware, configure_logging
from backend.observability.metrics import (
    MetricsMiddleware,
    build_metrics_response,
    update_kafka_consumer_lag,
)

configure_logging("background-job-service")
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
    title="Self-Heal Background Job Service",
    version="0.3.0",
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

app.add_middleware(MetricsMiddleware, service_name="background-job-service")
app.add_middleware(RequestLoggingMiddleware, service_name="background-job-service")


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def ensure_job_access(job: Job, auth: AuthContext) -> None:
    if auth.is_service:
        return
    if job.owner_id != auth.user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have access to this job",
        )


class JobCreate(BaseModel):
    job_type: str = Field(min_length=1, max_length=100)
    source_service: str = Field(min_length=1, max_length=100)
    input_data: dict | None = None
    max_retries: int = Field(default=3, ge=0, le=10)
    owner_id: int | None = None

    @field_validator("job_type", "source_service")
    @classmethod
    def strip_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field cannot be blank")
        return cleaned


class JobStatusUpdate(BaseModel):
    status: str = Field(
        pattern="^(queued|in_progress|completed|failed|cancelled)$"
    )
    result: str | None = None
    error_message: str | None = None


class JobResponse(BaseModel):
    id: int
    owner_id: int | None
    job_type: str
    source_service: str
    status: str
    input_data: dict | None
    result: str | None
    error_message: str | None
    created_at: datetime
    updated_at: datetime
    retry_count: int
    max_retries: int
    next_retry_at: datetime | None


def build_job_response(job: Job) -> JobResponse:
    parsed_input = None
    if job.input_data is not None:
        try:
            parsed_input = json.loads(job.input_data)
        except ValueError:
            parsed_input = {"_raw": job.input_data}

    return JobResponse(
        id=job.id,
        owner_id=job.owner_id,
        job_type=job.job_type,
        source_service=job.source_service,
        status=job.status,
        input_data=parsed_input,
        result=job.result,
        error_message=job.error_message,
        created_at=job.created_at,
        updated_at=job.updated_at,
        retry_count=job.retry_count,
        max_retries=job.max_retries,
        next_retry_at=job.next_retry_at,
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
        "service": "background-job-service",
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
    return {"service": "background-job-service", "status": "alive"}


@app.get("/health/ready")
def readiness_check():
    ready, payload = build_readiness_payload(
        "background-job-service",
        {
            "database": lambda: check_postgres(SessionLocal),
            "redis": check_redis,
            "kafka": lambda: "healthy" if is_kafka_healthy() else "unhealthy",
            "worker": lambda: check_worker_heartbeat("background-job-worker"),
            "scheduler": lambda: check_worker_heartbeat("background-job-scheduler"),
        },
    )
    if not ready:
        return JSONResponse(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content=payload)
    return payload


@app.get("/metrics")
def metrics():
    return build_metrics_response(
        "background-job-service",
        extra_collector=lambda: update_kafka_consumer_lag(
            "background-job-service",
            "background-jobs",
            "background-job-workers",
        ),
    )


@app.get("/jobs/types")
def list_job_types():
    return {
        "supported_job_types": SUPPORTED_JOB_TYPES,
    }


@app.get("/jobs/metrics")
def get_job_metrics(
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(get_auth_context),
):
    stmt = select(Job.status, func.count(Job.id)).group_by(Job.status)
    if not auth.is_service:
        stmt = stmt.where(Job.owner_id == auth.user_id)

    job_counts = db.execute(stmt).all()

    counts = {
        "queued": 0,
        "in_progress": 0,
        "completed": 0,
        "failed": 0,
        "cancelled": 0,
    }

    for job_status, count in job_counts:
        if job_status in counts:
            counts[job_status] = count

    return {
        "total_jobs": sum(counts.values()),
        "jobs_by_status": counts,
    }


@app.post(
    "/jobs",
    response_model=JobResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_job(
    request: JobCreate,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(get_auth_context),
):
    owner_id = request.owner_id if auth.is_service else auth.user_id

    job = Job(
        owner_id=owner_id,
        job_type=request.job_type,
        source_service=request.source_service,
        status="queued",
        max_retries=request.max_retries,
        input_data=(
            json.dumps(request.input_data)
            if request.input_data is not None
            else None
        ),
    )

    db.add(job)
    try:
        db.commit()
        db.refresh(job)
    except SQLAlchemyError:
        db.rollback()
        logger.exception("Failed to create job")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to create job",
        )

    try:
        enqueue_job(job.id)
    except Exception:
        logger.exception("Failed to enqueue job %s; scheduling retry via scheduler", job.id)
        job.next_retry_at = datetime.now(timezone.utc) + timedelta(seconds=2)
        job.error_message = "Deferred enqueue: messaging broker temporarily unavailable"
        db.commit()
        db.refresh(job)
    else:
        try:
            publish_job_event("job.created", job.id, {"job_type": job.job_type})
        except Exception:
            logger.warning("Failed to publish job.created event for job %s", job.id, exc_info=True)

    return build_job_response(job)


@app.get("/jobs", response_model=list[JobResponse])
def list_jobs(
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(get_auth_context),
):
    query = select(Job).order_by(Job.id)
    if not auth.is_service:
        query = query.where(Job.owner_id == auth.user_id)

    jobs = db.scalars(query).all()
    return [build_job_response(job) for job in jobs]


@app.get("/jobs/{job_id}", response_model=JobResponse)
def get_job(
    job_id: int,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(get_auth_context),
):
    job = db.get(Job, job_id)

    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Job not found",
        )

    ensure_job_access(job, auth)
    return build_job_response(job)


@app.patch("/jobs/{job_id}/status", response_model=JobResponse)
def update_job_status(
    job_id: int,
    request: JobStatusUpdate,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(get_auth_context),
):
    job = db.get(Job, job_id)

    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Job not found",
        )

    ensure_job_access(job, auth)

    job.status = request.status

    if request.result is not None:
        job.result = request.result

    if request.error_message is not None:
        job.error_message = request.error_message

    if request.status in {"completed", "failed", "cancelled"}:
        job.next_retry_at = None

    try:
        db.commit()
        db.refresh(job)
    except SQLAlchemyError:
        db.rollback()
        logger.exception("Failed to update status for job %s", job_id)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to update job status",
        )

    try:
        publish_job_event(
            f"job.{job.status}",
            job.id,
            {"job_type": job.job_type},
        )
    except Exception:
        logger.warning("Failed to publish job.%s event for job %s", job.status, job.id, exc_info=True)

    return build_job_response(job)

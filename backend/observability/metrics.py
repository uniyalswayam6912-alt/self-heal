import logging
import os
import time

import psutil
from fastapi import Response
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request

logger = logging.getLogger(__name__)

_PROCESS = psutil.Process(os.getpid())
# Prime cpu_percent so subsequent non-blocking calls return meaningful values.
_PROCESS.cpu_percent(interval=None)

HTTP_REQUESTS_TOTAL = Counter(
    "http_requests_total",
    "Total HTTP requests handled by the service",
    ["service", "method", "path", "status_code"],
)

HTTP_REQUEST_DURATION_SECONDS = Histogram(
    "http_request_duration_seconds",
    "HTTP request duration in seconds",
    ["service", "method", "path"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
)

HTTP_ERRORS_TOTAL = Counter(
    "http_errors_total",
    "Total HTTP 5xx server error responses",
    ["service", "method", "path", "status_code"],
)

PROCESS_CPU_PERCENT = Gauge(
    "selfheal_process_cpu_percent",
    "Process CPU utilization percentage",
    ["service"],
)

PROCESS_MEMORY_RSS_BYTES = Gauge(
    "selfheal_process_memory_rss_bytes",
    "Process resident set size memory in bytes",
    ["service"],
)

BACKGROUND_JOBS_TOTAL = Counter(
    "background_jobs_total",
    "Total background job outcomes",
    ["job_type", "status"],
)

BACKGROUND_JOB_DURATION_SECONDS = Histogram(
    "background_job_duration_seconds",
    "Background job execution duration in seconds",
    ["job_type"],
)

KAFKA_CONSUMER_LAG = Gauge(
    "kafka_consumer_lag",
    "Estimated Kafka consumer lag per topic and partition",
    ["service", "topic", "partition", "group_id"],
)

EXTERNAL_API_REQUESTS_TOTAL = Counter(
    "external_api_requests_total",
    "Total outbound external API requests",
    ["service", "platform", "method", "status_code", "success"],
)

EXTERNAL_API_FAILURES_TOTAL = Counter(
    "external_api_failures_total",
    "Total outbound external API failures",
    ["service", "platform", "reason"],
)

EXTERNAL_API_DURATION_SECONDS = Histogram(
    "external_api_duration_seconds",
    "Outbound external API request duration in seconds",
    ["service", "platform"],
)


def _route_template(request: Request) -> str:
    route = request.scope.get("route")
    if route is not None and hasattr(route, "path"):
        return route.path
    return request.url.path


def update_process_metrics(service_name: str) -> None:
    try:
        PROCESS_CPU_PERCENT.labels(service=service_name).set(_PROCESS.cpu_percent(interval=None))
        PROCESS_MEMORY_RSS_BYTES.labels(service=service_name).set(_PROCESS.memory_info().rss)
    except Exception:
        logger.debug("Failed to collect process metrics", exc_info=True)


def update_kafka_consumer_lag(
    service_name: str,
    topic: str,
    group_id: str,
    bootstrap_servers: str | None = None,
) -> None:
    servers = bootstrap_servers or os.getenv("KAFKA_BOOTSTRAP_SERVERS", "kafka:9092")
    consumer = None
    try:
        from kafka import KafkaConsumer, TopicPartition

        consumer = KafkaConsumer(
            bootstrap_servers=servers,
            group_id=group_id,
            request_timeout_ms=2000,
        )
        partitions = consumer.partitions_for_topic(topic)
        if not partitions:
            return
        tps = [TopicPartition(topic, p) for p in partitions]
        end_offsets = consumer.end_offsets(tps)
        for tp in tps:
            committed = consumer.committed(tp)
            end_offset = end_offsets.get(tp, 0)
            lag = max(0, end_offset - (committed if committed is not None else 0))
            KAFKA_CONSUMER_LAG.labels(
                service=service_name,
                topic=topic,
                partition=str(tp.partition),
                group_id=group_id,
            ).set(lag)
    except Exception:
        logger.debug("Kafka lag inspection unavailable for %s/%s", topic, group_id, exc_info=True)
    finally:
        if consumer is not None:
            try:
                consumer.close()
            except Exception:
                pass


class MetricsMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, service_name: str):
        super().__init__(app)
        self.service_name = service_name

    async def dispatch(self, request: Request, call_next) -> Response:
        if request.url.path == "/metrics":
            return await call_next(request)

        start = time.perf_counter()
        status_code = 500
        try:
            response = await call_next(request)
            status_code = response.status_code
            return response
        finally:
            duration = time.perf_counter() - start
            path = _route_template(request)
            method = request.method
            status_str = str(status_code)

            HTTP_REQUESTS_TOTAL.labels(
                service=self.service_name,
                method=method,
                path=path,
                status_code=status_str,
            ).inc()
            HTTP_REQUEST_DURATION_SECONDS.labels(
                service=self.service_name,
                method=method,
                path=path,
            ).observe(duration)

            if status_code >= 500:
                HTTP_ERRORS_TOTAL.labels(
                    service=self.service_name,
                    method=method,
                    path=path,
                    status_code=status_str,
                ).inc()


def build_metrics_response(service_name: str, extra_collector=None) -> Response:
    update_process_metrics(service_name)
    if extra_collector is not None:
        try:
            extra_collector()
        except Exception:
            logger.debug("Extra metrics collector failed", exc_info=True)
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)

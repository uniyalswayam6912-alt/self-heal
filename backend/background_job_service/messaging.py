import json
import logging
import os
import socket
import threading

from kafka import KafkaProducer

logger = logging.getLogger(__name__)

_producer_lock = threading.Lock()
_kafka_producer: KafkaProducer | None = None


def get_kafka_bootstrap_servers() -> str:
    return os.getenv("KAFKA_BOOTSTRAP_SERVERS", "kafka:9092")


def get_kafka_producer() -> KafkaProducer:
    global _kafka_producer
    if _kafka_producer is None:
        with _producer_lock:
            if _kafka_producer is None:
                _kafka_producer = KafkaProducer(
                    bootstrap_servers=get_kafka_bootstrap_servers(),
                    value_serializer=lambda value: json.dumps(value).encode("utf-8"),
                    request_timeout_ms=5000,
                    max_block_ms=5000,
                )
    return _kafka_producer


def is_kafka_healthy() -> bool:
    try:
        producer = get_kafka_producer()
        if producer.bootstrap_connected():
            return True
        metadata = getattr(producer, "_metadata", None)
        if metadata is not None and metadata.brokers():
            broker = next(iter(metadata.brokers()))
            with socket.create_connection((broker.host, broker.port), timeout=2):
                return True
        return False
    except Exception:
        logger.warning("Kafka health check failed", exc_info=True)
        return False


def publish_job_event(event_type: str, job_id: int, extra: dict | None = None) -> None:
    event = {
        "event_type": event_type,
        "job_id": job_id,
    }
    if extra:
        event.update(extra)

    producer = get_kafka_producer()
    producer.send("job-events", value=event)
    producer.flush(timeout=5)


def enqueue_job(job_id: int, retry_count: int = 0) -> None:
    message = {
        "job_id": job_id,
        "retry_count": retry_count,
    }

    producer = get_kafka_producer()
    producer.send("background-jobs", value=message)
    producer.flush(timeout=5)


def publish_notification_event(event: dict) -> None:
    producer = get_kafka_producer()
    producer.send("notification-events", value=event)
    producer.flush(timeout=5)

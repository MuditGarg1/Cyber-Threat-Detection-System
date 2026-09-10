"""
src/utils/kafka_config.py
=========================
Central configuration for all Kafka connection settings and topic names.
Edit this file to change broker addresses or topic names for your environment.

PRODUCTION NOTE:
    In production you would use TLS + SASL authentication, separate configs
    per environment (dev/staging/prod), and secrets from a vault — not
    plain-text settings in source code.
"""

import os

# ── Broker ────────────────────────────────────────────────────────────────────
# Reads KAFKA_BOOTSTRAP_SERVERS env var so the same code works both:
#   • locally  → localhost:9092  (default)
#   • in Docker → kafka:29092    (set via docker-compose environment section)
BOOTSTRAP_SERVERS: str = os.environ.get("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")

# ── Topic names ───────────────────────────────────────────────────────────────
# Input topics — raw security events
TOPIC_HTTP_LOGS: str      = "http-logs"
TOPIC_NETWORK_FLOWS: str  = "network-flows"
TOPIC_AUTH_EVENTS: str    = "auth-events"

# Intermediate topic — windowed feature vectors ready for inference
TOPIC_FEATURE_VECTORS: str = "feature-vectors"

# Output topic — threat verdicts published by the decision engine
TOPIC_ALERTS: str = "alerts"

# All raw input topics (used by the consumer to subscribe at once)
ALL_INPUT_TOPICS: list[str] = [
    TOPIC_HTTP_LOGS,
    TOPIC_NETWORK_FLOWS,
    TOPIC_AUTH_EVENTS,
]

# ── Producer defaults ─────────────────────────────────────────────────────────
PRODUCER_CONFIG: dict = {
    "bootstrap.servers": BOOTSTRAP_SERVERS,
    # Batch messages for up to 5 ms before sending (improves throughput)
    "linger.ms": 5,
    # Retry on transient errors
    "retries": 3,
}

# ── Consumer defaults ─────────────────────────────────────────────────────────
def get_consumer_config(group_id: str) -> dict:
    """
    Return a confluent-kafka consumer config dict for the given consumer group.

    Each component (feature extractor, decision engine, dashboard) uses a
    DIFFERENT group_id so they each receive ALL messages independently.

    PRODUCTION NOTE:
        Consumer groups allow horizontal scaling — multiple instances of the
        same consumer share the load across Kafka partitions.
    """
    return {
        "bootstrap.servers": BOOTSTRAP_SERVERS,
        "group.id": group_id,
        # Start from the earliest message if no committed offset exists.
        # Use "latest" in production to skip historical data on restart.
        "auto.offset.reset": "earliest",
        # Automatically commit offsets every second
        "enable.auto.commit": True,
        "auto.commit.interval.ms": 1000,
    }

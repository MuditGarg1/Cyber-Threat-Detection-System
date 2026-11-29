"""
src/7_redis_consumer.py
=========================
Kafka to Redis cacher for alerts.

This script runs as a background service. It consumes alerts from the 
Kafka 'alerts' topic and caches them in Redis so the Streamlit dashboard 
can query them statelessly.
"""

import json
import os
import sys
import signal
import time
from pathlib import Path

import redis
from confluent_kafka import Consumer

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.utils.kafka_config import TOPIC_ALERTS, get_consumer_config

CONSUMER_GROUP = "redis-cacher-group"
MAX_ALERTS = 500
REDIS_HOST = os.environ.get("REDIS_HOST", "localhost")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))

_running = True

def handle_signal(sig, frame):
    global _running
    print(f"\n[REDIS-CONSUMER] Signal {sig} received — shutting down...")
    _running = False

signal.signal(signal.SIGINT,  handle_signal)
signal.signal(signal.SIGTERM, handle_signal)

def main():
    print(f"[REDIS-CONSUMER] Connecting to Redis at {REDIS_HOST}:{REDIS_PORT}...")
    r = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)
    
    # Check connection
    try:
        r.ping()
        print("[REDIS-CONSUMER] Connected to Redis successfully.")
    except redis.ConnectionError:
        print("[REDIS-CONSUMER] ERROR: Could not connect to Redis.")
        sys.exit(1)

    consumer = Consumer(get_consumer_config(CONSUMER_GROUP))
    consumer.subscribe([TOPIC_ALERTS])

    print(f"[REDIS-CONSUMER] Listening on '{TOPIC_ALERTS}' Kafka topic...")

    total_cached = 0

    try:
        while _running:
            msg = consumer.poll(timeout=1.0)
            if msg is None:
                continue
            if msg.error():
                print(f"[REDIS-CONSUMER] Kafka error: {msg.error()}")
                continue

            try:
                raw_value = msg.value().decode("utf-8")
                # Parse to ensure it's valid JSON
                alert = json.loads(raw_value)
                
                # Push the raw JSON string to the front of the Redis list
                pipe = r.pipeline()
                pipe.lpush("recent_alerts", raw_value)
                # Trim the list to keep only the latest MAX_ALERTS
                pipe.ltrim("recent_alerts", 0, MAX_ALERTS - 1)
                pipe.hincrby("alert_counts_v2", "total", 1)
                pipe.hincrby("alert_counts_v2", str(alert.get("verdict", "UNKNOWN")), 1)
                
                # Optional: Update IP stats
                src_ip = alert.get("src_ip", "unknown")
                if alert.get("verdict") != "BENIGN":
                    pipe.zincrby("top_attackers", 1, src_ip)
                
                pipe.execute()
                total_cached += 1
                if total_cached % 50 == 0:
                    print(f"[REDIS-CONSUMER] Cached {total_cached} alerts so far.")

            except Exception as e:
                print(f"[REDIS-CONSUMER] Processing error: {e}")
                continue

    finally:
        consumer.close()
        print("[REDIS-CONSUMER] Shutdown complete.")

if __name__ == "__main__":
    main()

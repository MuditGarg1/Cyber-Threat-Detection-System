"""
src/2_consumer_features.py
===========================
Kafka consumer + windowed feature extraction.

What it does
------------
1. Subscribes to all three raw event topics simultaneously
   (http-logs, network-flows, auth-events).
2. Deserialises each JSON record into a RawEvent.
3. Feeds events into two WindowStore instances (1-min and 5-min windows)
   keyed by source IP.
4. When a window bucket closes, publishes the feature vector as JSON
   to the 'feature-vectors' Kafka topic.
5. Also saves feature vectors to a local CSV (--offline-csv flag) so
   you can train the model WITHOUT Kafka running.

Usage
-----
  # Live mode — reads from Kafka, writes features back to Kafka
  python src/2_consumer_features.py

  # Offline mode — additionally dump features to a CSV file
  python src/2_consumer_features.py --offline-csv data/features.csv

  # Limit runtime for quick testing
  python src/2_consumer_features.py --max-messages 5000

SIMPLIFIED vs PRODUCTION:
  In-memory WindowStore is used here. In production, Apache Flink or
  Kafka Streams would handle state across multiple consumer instances,
  fault-tolerant exactly-once semantics, and watermark-based late-arrival
  handling for out-of-order events.
"""

import argparse
import csv
import json
import signal
import sys
import time
from pathlib import Path

from confluent_kafka import Consumer, Producer

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.utils.feature_store import RawEvent, WindowStore, WINDOW_1MIN, WINDOW_5MIN
from src.utils.kafka_config import (
    ALL_INPUT_TOPICS,
    PRODUCER_CONFIG,
    TOPIC_FEATURE_VECTORS,
    get_consumer_config,
)

# Consumer group ID — change if you want a separate offset position
CONSUMER_GROUP = "feature-extractor-group"

# How long to wait (ms) for new messages before checking window expiry
POLL_TIMEOUT_MS = 500

# ── Global flag for graceful shutdown on SIGINT / SIGTERM ────────────────────
_running = True


def handle_signal(sig, frame):
    global _running
    print(f"\n[CONSUMER] Received signal {sig} — shutting down gracefully...")
    _running = False


signal.signal(signal.SIGINT,  handle_signal)
signal.signal(signal.SIGTERM, handle_signal)


def parse_event(msg_value: bytes, topic: str) -> RawEvent | None:
    """
    Deserialise a Kafka message into a RawEvent.
    Returns None if the message cannot be parsed (malformed JSON, missing fields).
    """
    try:
        data = json.loads(msg_value.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        print(f"[CONSUMER] Bad message on {topic}: {e}")
        return None

    try:
        return RawEvent(
            src_ip      = data.get("src_ip", "0.0.0.0"),
            dst_ip      = data.get("dst_ip", "0.0.0.0"),
            dst_port    = int(data.get("dst_port", 0) or 0),
            protocol    = str(data.get("protocol", "TCP")).upper(),
            bytes_sent  = float(data.get("bytes_sent", 0) or 0),
            bytes_recv  = float(data.get("bytes_recv", 0) or 0),
            packets     = int(data.get("packets", 1) or 1),
            timestamp   = float(data.get("timestamp", time.time())),
            topic       = topic,
            http_method = data.get("http_method"),
            http_status = data.get("http_status"),
            http_url    = data.get("http_url"),
            auth_success= data.get("auth_success"),
            label       = data.get("label"),
        )
    except (KeyError, ValueError, TypeError) as e:
        print(f"[CONSUMER] Failed to construct RawEvent: {e} | data={data}")
        return None


def publish_feature_vector(producer: Producer, feat_dict: dict) -> None:
    """Publish one feature vector JSON to the feature-vectors Kafka topic."""
    key = feat_dict.get("src_ip", "unknown").encode()
    value = json.dumps(feat_dict).encode()
    producer.produce(
        topic=TOPIC_FEATURE_VECTORS,
        key=key,
        value=value,
    )
    # Non-blocking poll — just clears the delivery callback queue
    producer.poll(0)


def features_to_csv_row(feat_dict: dict, fieldnames: list | None) -> tuple[dict, list]:
    """
    Convert a feature dict to a flat CSV row.
    Returns (row_dict, updated_fieldnames).
    The first call establishes the column order; subsequent calls reuse it.
    """
    if fieldnames is None:
        fieldnames = sorted(feat_dict.keys())
    row = {k: feat_dict.get(k, "") for k in fieldnames}
    return row, fieldnames


def main():
    parser = argparse.ArgumentParser(
        description="Consume raw security events from Kafka and emit windowed feature vectors"
    )
    parser.add_argument("--offline-csv", default=None,
                        help="Path to save feature vectors as CSV (for offline training)")
    parser.add_argument("--max-messages", type=int, default=None,
                        help="Stop after processing this many raw messages")
    parser.add_argument("--window", choices=["1min", "5min", "both"], default="both",
                        help="Which window size(s) to use (default: both)")
    args = parser.parse_args()

    # ── Set up Kafka consumer ────────────────────────────────────────────────
    consumer = Consumer(get_consumer_config(CONSUMER_GROUP))
    consumer.subscribe(ALL_INPUT_TOPICS)
    print(f"[CONSUMER] Subscribed to topics: {ALL_INPUT_TOPICS}")

    # ── Set up Kafka producer (writes feature vectors) ───────────────────────
    producer = Producer(PRODUCER_CONFIG)
    print(f"[CONSUMER] Will publish feature vectors to: {TOPIC_FEATURE_VECTORS}")

    # ── Window stores ────────────────────────────────────────────────────────
    stores: list[WindowStore] = []
    if args.window in ("1min", "both"):
        stores.append(WindowStore(window_size=WINDOW_1MIN))
    if args.window in ("5min", "both"):
        stores.append(WindowStore(window_size=WINDOW_5MIN))

    # ── CSV writer setup ─────────────────────────────────────────────────────
    csv_file   = None
    csv_writer = None
    fieldnames = None

    if args.offline_csv:
        csv_path = Path(args.offline_csv)
        csv_path.parent.mkdir(parents=True, exist_ok=True)
        csv_file = open(csv_path, "w", newline="", buffering=1)
        # DictWriter initialised after first feature dict establishes fieldnames
        print(f"[CONSUMER] Feature vectors also saved to: {csv_path}")

    # ── Counters ─────────────────────────────────────────────────────────────
    msg_count      = 0
    vector_count   = 0
    last_evict_ts  = time.time()

    print("[CONSUMER] Listening for events... (Ctrl+C to stop)\n")

    try:
        while _running:
            # poll() blocks for up to POLL_TIMEOUT_MS ms, then returns None
            msg = consumer.poll(POLL_TIMEOUT_MS / 1000)

            if msg is None:
                # No message in this poll interval — check if it's time to
                # evict stale window buckets from memory
                if time.time() - last_evict_ts > 60:
                    for store in stores:
                        store.evict_old(time.time())
                    last_evict_ts = time.time()
                continue

            if msg.error():
                print(f"[CONSUMER] Kafka error: {msg.error()}")
                continue

            msg_count += 1
            topic = msg.topic()
            event = parse_event(msg.value(), topic)
            if event is None:
                continue

            # Feed event into each window store and collect any closed windows
            for store in stores:
                for feat_dict in store.ingest(event):
                    vector_count += 1

                    # Publish to Kafka
                    publish_feature_vector(producer, feat_dict)

                    # Write to CSV if requested
                    if csv_file is not None:
                        row, fieldnames = features_to_csv_row(feat_dict, fieldnames)
                        if csv_writer is None:
                            # First row — write header then data
                            csv_writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
                            csv_writer.writeheader()
                        csv_writer.writerow(row)

                    if vector_count % 100 == 0:
                        print(
                            f"[CONSUMER] msgs={msg_count:,}  "
                            f"vectors_emitted={vector_count:,}  "
                            f"open_buckets={sum(len(s._buckets) for s in stores)}"
                        )

            # Check max-messages limit
            if args.max_messages and msg_count >= args.max_messages:
                print(f"[CONSUMER] Reached --max-messages={args.max_messages}. Stopping.")
                break

    finally:
        # ── Graceful shutdown ────────────────────────────────────────────────
        print("\n[CONSUMER] Flushing remaining window buckets...")
        for store in stores:
            for feat_dict in store.flush_all():
                vector_count += 1
                publish_feature_vector(producer, feat_dict)
                if csv_file and csv_writer:
                    row, fieldnames = features_to_csv_row(feat_dict, fieldnames)
                    csv_writer.writerow(row)

        producer.flush(timeout=30)
        consumer.close()
        if csv_file:
            csv_file.close()

        print(f"\n[CONSUMER] Shutdown complete.")
        print(f"  Total raw messages consumed : {msg_count:,}")
        print(f"  Total feature vectors emitted: {vector_count:,}")
        if args.offline_csv:
            print(f"  CSV saved to: {args.offline_csv}")


if __name__ == "__main__":
    main()

# -*- coding: utf-8 -*-
"""
src/1_producer.py
==================
Kafka producer — reads a labeled security dataset CSV row by row and
streams records to appropriate Kafka topics, simulating real-time ingestion.

Supported datasets
------------------
  --dataset cicids2017  (default)  78-feature network flow CSV
  --dataset nslkdd                 41-feature classic benchmark

Topics produced to
------------------
  http-logs       — HTTP-layer records (when HTTP features are present)
  network-flows   — IP/port/packet-level flow records
  auth-events     — Authentication attempt records (brute force, credential)

Usage examples
--------------
  # Stream CICIDS2017 at 100 records/sec (0.01 s delay)
  python src/1_producer.py --file data/CICIDS2017_sample.csv --delay 0.01

  # Stream NSL-KDD with 0.05 s delay between records
  python src/1_producer.py --file data/KDDTrain+.csv --dataset nslkdd --delay 0.05

  # Dry run — validate CSV schema without connecting to Kafka
  python src/1_producer.py --file data/CICIDS2017_sample.csv --dry-run

SIMPLIFIED vs PRODUCTION:
  Here we read a static CSV and replay it.  In production, log shippers
  (Filebeat, Fluentd) or eBPF kernel probes would push live events
  directly to Kafka with zero latency.
"""

import argparse
import json
import sys
import time
from pathlib import Path

import pandas as pd
# pyrefly: ignore [missing-import]
from confluent_kafka import Producer
from tqdm import tqdm

# Add project root to path so 'src.utils' imports work when running directly
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.utils.kafka_config import (
    PRODUCER_CONFIG,
    TOPIC_AUTH_EVENTS,
    TOPIC_HTTP_LOGS,
    TOPIC_NETWORK_FLOWS,
)

# =============================================================================
# Dataset column mappings
# =============================================================================
# Each dataset has different column names for the same concepts.
# We normalise them to a common schema here so downstream code is dataset-agnostic.

# CICIDS2017 column names (as-is from the dataset; note leading spaces in some)
CICIDS_MAP = {
    "src_ip":        " Source IP",
    "dst_ip":        " Destination IP",
    "src_port":      " Source Port",
    "dst_port":      " Destination Port",
    "protocol":      " Protocol",
    "pkt_count":     " Total Fwd Packets",
    "bytes_fwd":     " Total Length of Fwd Packets",
    "bytes_bwd":     " Total Length of Bwd Packets",
    "duration":      " Flow Duration",
    "label":         " Label",
    # HTTP proxy (CICIDS doesn't have HTTP columns, but we can infer from port)
    "http_method":   None,
    "http_status":   None,
    "http_url":      None,
    # Auth proxy: brute force labels will set auth fields
    "auth_success":  None,
}

# NSL-KDD column names
NSLKDD_COLUMNS = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins",
    "logged_in", "num_compromised", "root_shell", "su_attempted",
    "num_root", "num_file_creations", "num_shells", "num_access_files",
    "num_outbound_cmds", "is_host_login", "is_guest_login", "count",
    "srv_count", "serror_rate", "srv_serror_rate", "rerror_rate",
    "srv_rerror_rate", "same_srv_rate", "diff_srv_rate",
    "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
    "label", "difficulty",
]

NSLKDD_MAP = {
    "src_ip":       None,   # NSL-KDD doesn't include actual IPs
    "dst_ip":       None,
    "src_port":     None,
    "dst_port":     None,
    "protocol":     "protocol_type",
    "pkt_count":    "count",
    "bytes_fwd":    "src_bytes",
    "bytes_bwd":    "dst_bytes",
    "duration":     "duration",
    "label":        "label",
    "http_method":  None,
    "http_status":  None,
    "http_url":     None,
    "auth_success": "logged_in",
}

# Attack classes that imply HTTP activity (for routing to http-logs topic)
HTTP_ATTACK_CLASSES = {"slowloris", "hulk", "goldeneye", "slowhttptest", "web attack"}

# Attack classes that imply auth activity (for routing to auth-events topic)
AUTH_ATTACK_CLASSES = {"brute force", "ftp-patator", "ssh-patator", "credential stuffing"}


def delivery_report(err, msg):
    """Callback invoked by the Kafka producer after each message is acknowledged."""
    if err is not None:
        print(f"[PRODUCER] Delivery failed for {msg.topic()}: {err}")
    # Uncomment for verbose delivery confirmation:
    # else:
    #     print(f"[PRODUCER] Delivered to {msg.topic()} [{msg.partition()}] @ {msg.offset()}")


def normalise_row(row: pd.Series, col_map: dict, dataset: str, idx: int) -> dict:
    """
    Translate a raw CSV row into a normalised event dict using col_map.
    Missing values are filled with sensible defaults.
    """

    def get(col_alias: str, default=None):
        """Get value by alias; return default if column is None or missing."""
        col = col_map.get(col_alias)
        if col is None or col not in row.index:
            return default
        val = row[col]
        return default if pd.isna(val) else val

    label_raw = str(get("label", "UNKNOWN")).strip()

    # Synthesise a source IP from row index for NSL-KDD (which has none)
    if dataset == "nslkdd":
        # Group by row modulo to simulate a few distinct source IPs
        fake_src_ip = f"192.168.{(idx // 100) % 255}.{idx % 255}"
        src_ip = fake_src_ip
        dst_ip = f"10.0.0.{(idx * 7) % 255}"
    else:
        src_ip = str(get("src_ip", f"10.0.{(idx // 100) % 255}.{idx % 255}"))
        dst_ip = str(get("dst_ip", "192.168.1.1"))

    protocol_raw = str(get("protocol", "TCP")).upper()
    # CICIDS uses numeric protocol codes: 6=TCP, 17=UDP, 1=ICMP
    protocol_map = {"6": "TCP", "17": "UDP", "1": "ICMP", "0": "ICMP"}
    protocol = protocol_map.get(protocol_raw, protocol_raw)

    event = {
        "src_ip":     src_ip,
        "dst_ip":     dst_ip,
        "src_port":   int(get("src_port", 0) or 0),
        "dst_port":   int(get("dst_port", 80) or 80),
        "protocol":   protocol,
        "packets":    int(get("pkt_count", 1) or 1),
        "bytes_sent": float(get("bytes_fwd", 0) or 0),
        "bytes_recv": float(get("bytes_bwd", 0) or 0),
        "duration":   float(get("duration", 0) or 0),
        "timestamp":  time.time(),
        "label":      label_raw,
        "row_idx":    idx,
    }

    # HTTP fields (synthetic for non-HTTP datasets)
    label_lower = label_raw.lower()
    if any(a in label_lower for a in HTTP_ATTACK_CLASSES) or event["dst_port"] in (80, 443, 8080):
        event["http_method"] = "GET" if "web attack" in label_lower else "POST"
        event["http_status"] = 200 if label_lower in ("benign", "normal") else 503
        event["http_url"]    = f"/api/resource/{idx % 20}"

    # Auth fields
    if any(a in label_lower for a in AUTH_ATTACK_CLASSES):
        event["auth_success"] = (label_lower in ("benign", "normal"))

    return event


def route_event(event: dict) -> str:
    """
    Decide which Kafka topic this event should go to.

    Routing logic (simplified):
      - If event has HTTP fields  → http-logs
      - If event has auth fields  → auth-events
      - Otherwise                 → network-flows (default)

    PRODUCTION NOTE:
        A real router would parse raw packet payloads or log formats to
        determine the event type, not infer it from feature presence.
    """
    if "http_method" in event:
        return TOPIC_HTTP_LOGS
    if "auth_success" in event:
        return TOPIC_AUTH_EVENTS
    return TOPIC_NETWORK_FLOWS


def load_dataset(csv_path: Path, dataset: str) -> pd.DataFrame:
    """Load and lightly clean the CSV for the given dataset."""
    print(f"[PRODUCER] Loading {dataset.upper()} from {csv_path} ...")

    if dataset == "nslkdd":
        df = pd.read_csv(csv_path, header=None, names=NSLKDD_COLUMNS)
    else:
        # CICIDS — some versions have headers, some don't; detect automatically
        df = pd.read_csv(csv_path, low_memory=False)
        # Strip leading/trailing spaces from all column names
        df.columns = [c.strip() for c in df.columns]
        # Re-add the space prefix that CICIDS_MAP expects (some exports strip it)
        # We do a fuzzy match: if "Source IP" exists, remap CICIDS_MAP
        has_space = " Source IP" in df.columns
        if not has_space:
            # Remap: strip space prefix from CICIDS_MAP values
            for key in CICIDS_MAP:
                if CICIDS_MAP[key] and CICIDS_MAP[key].startswith(" "):
                    CICIDS_MAP[key] = CICIDS_MAP[key].lstrip()

    # Drop all-NaN rows
    df = df.dropna(how="all").reset_index(drop=True)
    print(f"[PRODUCER] Loaded {len(df):,} rows. Label distribution:")
    label_col = NSLKDD_MAP["label"] if dataset == "nslkdd" else CICIDS_MAP.get("label", "Label")
    if label_col in df.columns:
        print(df[label_col].value_counts().to_string())
    return df


def main():
    parser = argparse.ArgumentParser(
        description="Stream a security dataset CSV row-by-row through Kafka"
    )
    parser.add_argument("--file",    required=True, help="Path to the dataset CSV file")
    parser.add_argument("--dataset", default="cicids2017",
                        choices=["cicids2017", "nslkdd"],
                        help="Dataset format (default: cicids2017)")
    parser.add_argument("--delay",   type=float, default=0.01,
                        help="Seconds to wait between messages (default: 0.01 = 100 rec/s)")
    parser.add_argument("--max-rows", type=int, default=None,
                        help="Stop after this many rows (default: all rows)")
    parser.add_argument("--dry-run", action="store_true",
                        help="Parse CSV and print sample events without connecting to Kafka")
    args = parser.parse_args()

    csv_path = Path(args.file)
    if not csv_path.exists():
        print(f"[ERROR] File not found: {csv_path}")
        sys.exit(1)

    col_map = NSLKDD_MAP if args.dataset == "nslkdd" else CICIDS_MAP
    df = load_dataset(csv_path, args.dataset)

    if args.max_rows:
        df = df.head(args.max_rows)

    # ── Kafka producer (skipped in dry-run mode) ─────────────────────────────
    producer = None
    if not args.dry_run:
        producer = Producer(PRODUCER_CONFIG)
        print(f"[PRODUCER] Connected to Kafka at {PRODUCER_CONFIG['bootstrap.servers']}")
    else:
        print("[PRODUCER] DRY-RUN mode — no Kafka connection")

    # Topic counters for a summary at the end
    topic_counts = {TOPIC_HTTP_LOGS: 0, TOPIC_NETWORK_FLOWS: 0, TOPIC_AUTH_EVENTS: 0}

    print(f"[PRODUCER] Streaming {len(df):,} records with {args.delay:.3f}s delay...")

    try:
        for idx, row in tqdm(df.iterrows(), total=len(df), unit="rec"):
            event = normalise_row(row, col_map, args.dataset, int(idx))
            topic = route_event(event)
            topic_counts[topic] += 1

            if args.dry_run:
                # In dry-run, just print the first 5 events
                if idx < 5:
                    print(f"\n[DRY-RUN] -> {topic}:\n{json.dumps(event, indent=2)}")
            else:
                # Serialise to JSON bytes and produce to Kafka
                # Key = src_ip ensures all events from the same IP go to
                # the same partition (preserves per-IP ordering)
                producer.produce(
                    topic=topic,
                    key=event["src_ip"].encode(),
                    value=json.dumps(event).encode(),
                    callback=delivery_report,
                )
                # Poll for delivery callbacks every 1000 messages
                if idx % 1000 == 0:
                    producer.poll(0)

            if args.delay > 0:
                time.sleep(args.delay)

    except KeyboardInterrupt:
        print("\n[PRODUCER] Interrupted by user.")

    finally:
        if producer:
            print("[PRODUCER] Flushing remaining messages...")
            producer.flush(timeout=30)

    print("\n[PRODUCER] Done. Messages sent per topic:")
    for t, n in topic_counts.items():
        print(f"  {t}: {n:,}")


if __name__ == "__main__":
    main()

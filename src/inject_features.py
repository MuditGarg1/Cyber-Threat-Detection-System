"""
src/inject_features.py
=======================
Injects pre-computed feature vectors from a CSV directly into the
'feature-vectors' Kafka topic, bypassing the producer → consumer chain.

Use this when you already have feature-vector CSVs (e.g. from generate_sample.py
or from 2_consumer_features.py --offline-csv) and want to test the decision engine
and dashboard live without re-running the full raw-events pipeline.

Usage
-----
  python src/inject_features.py --csv data/sample_features.csv --delay 0.05
"""

import argparse
import json
import sys
import time
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.utils.kafka_config import PRODUCER_CONFIG, TOPIC_FEATURE_VECTORS


def main():
    parser = argparse.ArgumentParser(
        description="Inject feature vectors from CSV into the feature-vectors Kafka topic"
    )
    parser.add_argument("--csv",   default="data/sample_features.csv",
                        help="Path to feature-vector CSV")
    parser.add_argument("--delay", type=float, default=0.05,
                        help="Seconds between messages (default: 0.05)")
    parser.add_argument("--loop",  action="store_true",
                        help="Loop the CSV indefinitely (for long-running demo)")
    args = parser.parse_args()

    csv_path = Path(args.csv)
    if not csv_path.exists():
        print(f"[INJECT] ERROR: File not found: {csv_path}")
        sys.exit(1)

    from confluent_kafka import Producer
    producer = Producer(PRODUCER_CONFIG)
    print(f"[INJECT] Connected to Kafka at {PRODUCER_CONFIG['bootstrap.servers']}")
    print(f"[INJECT] Publishing to topic: {TOPIC_FEATURE_VECTORS}")

    iteration = 0
    while True:
        iteration += 1
        df = pd.read_csv(csv_path, low_memory=False).fillna(0)
        print(f"[INJECT] Iteration {iteration}: injecting {len(df):,} feature vectors ...")

        for idx, row in df.iterrows():
            feat_dict = row.to_dict()
            # Ensure numeric types are native Python floats (JSON serialisable)
            feat_dict = {k: float(v) if hasattr(v, "item") else v
                         for k, v in feat_dict.items()}
            # Add a synthetic src_ip based on row index for dashboard grouping
            if "src_ip" not in feat_dict or not feat_dict.get("src_ip"):
                feat_dict["src_ip"] = f"10.0.{(int(idx) // 100) % 255}.{int(idx) % 255}"

            key = str(feat_dict.get("src_ip", "unknown")).encode()
            producer.produce(
                topic=TOPIC_FEATURE_VECTORS,
                key=key,
                value=json.dumps(feat_dict).encode(),
            )
            if int(idx) % 500 == 0:
                producer.poll(0)

            if args.delay > 0:
                time.sleep(args.delay)

        producer.flush(timeout=30)
        print(f"[INJECT] Done with iteration {iteration}.")

        if not args.loop:
            break

    print("[INJECT] Finished.")


if __name__ == "__main__":
    main()

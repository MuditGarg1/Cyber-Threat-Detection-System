"""
data/generate_sample.py
========================
Generates a synthetic feature vector CSV that mimics what
2_consumer_features.py produces from a real dataset.

Use this to test the training and evaluation scripts without
downloading CICIDS2017 or NSL-KDD.

Usage
-----
  python data/generate_sample.py
  python data/generate_sample.py --rows 20000 --out data/sample_features.csv
"""

import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.utils.model_arch import N_AUTH, N_HTTP, N_NET, N_TIME

# =============================================================================
# Attack class definitions — each defines mean/std for key features
# to make the synthetic data plausibly separable
# =============================================================================

CLASSES = {
    # Label          (net_conn_per_sec, net_syn_ratio, http_req_per_sec, auth_failure_rate)
    "BENIGN":         (1.0,   0.05,  0.5,  0.02),
    "DDOS":           (500.0, 0.9,   0.1,  0.01),
    "PORTSCAN":       (200.0, 0.98,  0.01, 0.0),
    "BRUTEFORCE":     (2.0,   0.1,   0.01, 0.85),
    "WEB_ATTACK_XSS": (1.5,   0.05,  3.0,  0.1),
    "DOS_HULK":       (300.0, 0.7,   5.0,  0.0),
    "BOT":            (5.0,   0.3,   0.8,  0.2),
}

CLASS_WEIGHTS = [0.60, 0.08, 0.07, 0.08, 0.06, 0.07, 0.04]  # Imbalanced like real data

NET_COLS  = [f"net_feat_{i}"  for i in range(N_NET)]
HTTP_COLS = [f"http_feat_{i}" for i in range(N_HTTP)]
AUTH_COLS = [f"auth_feat_{i}" for i in range(N_AUTH)]
TIME_COLS = [f"time_feat_{i}" for i in range(N_TIME)]

# Use the real feature names from feature_store.py
NET_FEATURE_NAMES = [
    "net_num_connections", "net_total_bytes_sent", "net_total_bytes_recv",
    "net_total_packets", "net_unique_dst_ports", "net_unique_dst_ips",
    "net_bytes_per_sec", "net_packets_per_sec", "net_conn_per_sec",
    "net_syn_ratio", "net_ack_ratio", "net_bytes_ratio",
    "net_proto_tcp", "net_proto_udp", "net_proto_icmp", "net_proto_other",
]
HTTP_FEATURE_NAMES = [
    "http_requests", "http_req_per_sec", "http_error_4xx_rate",
    "http_error_5xx_rate", "http_unique_urls", "http_url_diversity",
]
AUTH_FEATURE_NAMES = [
    "auth_attempts", "auth_failures",
    "auth_failure_rate", "auth_attempts_per_sec",
]
TIME_FEATURE_NAMES = [
    "time_window_duration", "time_window_size",
    "time_hour_sin", "time_hour_cos", "time_event_density",
]

assert len(NET_FEATURE_NAMES)  == N_NET,  f"NET mismatch: {len(NET_FEATURE_NAMES)} != {N_NET}"
assert len(HTTP_FEATURE_NAMES) == N_HTTP
assert len(AUTH_FEATURE_NAMES) == N_AUTH
assert len(TIME_FEATURE_NAMES) == N_TIME

ALL_FEATURE_NAMES = NET_FEATURE_NAMES + HTTP_FEATURE_NAMES + AUTH_FEATURE_NAMES + TIME_FEATURE_NAMES


def generate_sample_row(label: str, rng: np.random.Generator) -> dict:
    """Generate one plausible feature row for the given label."""
    (conn_rate, syn_ratio, http_rate, auth_fail) = CLASSES[label]

    row = {}

    # ── Network features ──────────────────────────────────────────────────────
    row["net_conn_per_sec"]    = max(0, rng.normal(conn_rate, conn_rate * 0.2))
    row["net_num_connections"] = max(0, row["net_conn_per_sec"] * 60)
    row["net_syn_ratio"]       = min(1, max(0, rng.normal(syn_ratio, 0.05)))
    row["net_total_bytes_sent"]= max(0, rng.exponential(1000 * (conn_rate + 1)))
    row["net_total_bytes_recv"]= max(0, rng.exponential(500))
    row["net_total_packets"]   = max(1, row["net_num_connections"] * rng.integers(1, 5))
    row["net_unique_dst_ports"]= min(65535, max(1, rng.normal(
        1 if syn_ratio < 0.3 else conn_rate * 0.5, 2
    )))
    row["net_unique_dst_ips"]  = max(1, rng.normal(2, 1))
    row["net_bytes_per_sec"]   = row["net_total_bytes_sent"] / 60
    row["net_packets_per_sec"] = row["net_total_packets"] / 60
    row["net_bytes_ratio"]     = rng.uniform(0.3, 0.9)
    row["net_proto_tcp"]       = rng.integers(1, 100)
    row["net_proto_udp"]       = rng.integers(0, 20)
    row["net_proto_icmp"]      = rng.integers(0, 5)
    row["net_proto_other"]     = rng.integers(0, 3)
    row["net_ack_ratio"]       = 1.0 - row["net_syn_ratio"]  # complement of SYN ratio

    # ── HTTP features ─────────────────────────────────────────────────────────
    row["http_requests"]       = max(0, rng.normal(http_rate * 60, http_rate * 10))
    row["http_req_per_sec"]    = max(0, rng.normal(http_rate, http_rate * 0.3))
    row["http_error_4xx_rate"] = min(1, max(0, rng.normal(
        0.5 if label == "WEB_ATTACK_XSS" else 0.05, 0.05
    )))
    row["http_error_5xx_rate"] = min(1, max(0, rng.normal(
        0.3 if label in ("DOS_HULK", "DDOS") else 0.02, 0.02
    )))
    row["http_unique_urls"]    = max(0, rng.normal(
        5 if label == "WEB_ATTACK_XSS" else 1, 1
    ))
    row["http_url_diversity"]  = min(1, row["http_unique_urls"] / max(row["http_requests"], 1))

    # ── Auth features ─────────────────────────────────────────────────────────
    row["auth_attempts"]       = max(0, rng.normal(auth_fail * 50, 5))
    row["auth_failures"]       = min(
        row["auth_attempts"],
        max(0, rng.normal(auth_fail * row["auth_attempts"], 2))
    )
    row["auth_failure_rate"]   = min(1, max(0, rng.normal(auth_fail, 0.05)))
    row["auth_attempts_per_sec"]= row["auth_attempts"] / 60

    # ── Temporal features ─────────────────────────────────────────────────────
    import math, time
    t = time.time()
    hour = (t % 86400) / 3600
    row["time_window_duration"] = 60.0
    row["time_window_size"]     = 60.0
    row["time_hour_sin"]        = math.sin(2 * math.pi * hour / 24)
    row["time_hour_cos"]        = math.cos(2 * math.pi * hour / 24)
    row["time_event_density"]   = row["net_num_connections"] / 60

    # Ensure correct key ordering
    return {k: float(row.get(k, 0)) for k in ALL_FEATURE_NAMES}


def main():
    parser = argparse.ArgumentParser(description="Generate synthetic feature vectors for testing")
    parser.add_argument("--rows", type=int, default=5000, help="Number of rows to generate")
    parser.add_argument("--out",  default="data/sample_features.csv")
    args = parser.parse_args()

    rng     = np.random.default_rng(seed=42)
    classes = list(CLASSES.keys())
    weights = np.array(CLASS_WEIGHTS)
    weights /= weights.sum()

    rows   = []
    labels = rng.choice(classes, size=args.rows, p=weights)

    print(f"[GEN] Generating {args.rows:,} synthetic feature vectors ...")
    for lbl in labels:
        row = generate_sample_row(lbl, rng)
        row["label"]        = lbl
        row["src_ip"]       = f"192.168.{rng.integers(0,255)}.{rng.integers(0,255)}"
        row["window_start"] = float(int(__import__("time").time()))
        row["window_size"]  = 60.0
        rows.append(row)

    df = pd.DataFrame(rows)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(args.out, index=False)

    print(f"[GEN] Saved {len(df):,} rows to {args.out}")
    print("\nLabel distribution:")
    print(df["label"].value_counts().to_string())
    print(f"\nFeatures: {len(ALL_FEATURE_NAMES)} columns")
    print("Done! You can now run:")
    print(f"  python src/3_train_model.py --features-csv {args.out}")


if __name__ == "__main__":
    main()

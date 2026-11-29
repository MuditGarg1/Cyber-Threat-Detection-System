"""
src/utils/feature_store.py
==========================
In-memory sliding/tumbling window feature accumulator.

How it works
------------
Events arrive from Kafka with a timestamp.  We bucket them into 1-minute
and 5-minute tumbling windows keyed by (src_ip, window_start_epoch).

When a window bucket "closes" (a new event arrives in a later bucket for the
same src_ip), we:
  1. Compute aggregate statistics for the closed window.
  2. Yield a FeatureVector named-tuple ready for the ML pipeline.
  3. Evict old buckets to keep memory bounded.

SIMPLIFIED vs PRODUCTION
    Here we use a plain Python dict — good enough for a demo processing
    thousands of events per second on a single machine.
    In production you would use Apache Flink or Kafka Streams, which handle
    exactly-once semantics, state persistence, and horizontal scaling.
"""

from __future__ import annotations

import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Generator, Optional

# Window sizes in seconds
WINDOW_1MIN: int = 60
WINDOW_5MIN: int = 300

# Maximum number of closed buckets to keep in memory before eviction
MAX_EVICT_AGE_SECONDS: int = 600  # 10 minutes


@dataclass
class RawEvent:
    """Normalised representation of any incoming security event."""
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str           # TCP / UDP / ICMP / HTTP / ...
    bytes_sent: float
    bytes_recv: float
    packets: int
    timestamp: float        # Unix epoch seconds
    topic: str              # Which Kafka topic this came from
    # HTTP-specific (None for non-HTTP events)
    http_method: Optional[str] = None
    http_status: Optional[int] = None
    http_url: Optional[str] = None
    # Auth-specific
    auth_success: Optional[bool] = None
    # Ground-truth label (present during training, absent in live inference)
    label: Optional[str] = None
    tcp_flags: Optional[int] = None
    src_port: Optional[int] = None


@dataclass
class WindowBucket:
    """Accumulates raw events within one time window for one source IP."""
    src_ip: str
    window_start: float
    window_size: int

    # Counters
    total_packets: int = 0
    total_bytes_sent: float = 0.0
    total_bytes_recv: float = 0.0
    num_connections: int = 0
    seen_flows: set = field(default_factory=set)

    # Port diversity
    dst_ports: set = field(default_factory=set)
    dst_ips: set = field(default_factory=set)

    # Protocol counts
    protocol_counts: dict = field(default_factory=lambda: defaultdict(int))

    # TCP flag proxies (simplified: we count SYN-like vs ACK-like patterns)
    syn_count: int = 0   # producer marks if packet count >> 1 (SYN sweep)
    ack_count: int = 0

    # HTTP
    http_requests: int = 0
    http_errors_4xx: int = 0
    http_errors_5xx: int = 0
    unique_urls: set = field(default_factory=set)

    # Auth
    auth_attempts: int = 0
    auth_failures: int = 0

    # Labels seen in this window (for training)
    labels: list = field(default_factory=list)

    # Raw timestamps (to compute actual duration)
    first_ts: float = float("inf")
    last_ts: float = 0.0

    def ingest(self, event: RawEvent) -> None:
        """Add one event to this bucket."""
        self.total_packets += event.packets
        self.total_bytes_sent += event.bytes_sent
        self.total_bytes_recv += event.bytes_recv
        protocol = event.protocol.upper()
        if event.src_port is None or event.tcp_flags is None and protocol == "TCP":
            self.num_connections += 1
        else:
            key = (event.src_ip, event.dst_ip, event.src_port, event.dst_port, protocol)
            if key not in self.seen_flows:
                self.seen_flows.add(key)
                self.num_connections += 1
        if protocol in ("TCP", "UDP"):
            self.dst_ports.add(event.dst_port)
        self.dst_ips.add(event.dst_ip)
        self.protocol_counts[protocol] += 1
        if protocol == "TCP" and event.tcp_flags is not None:
            self.syn_count += int(bool(event.tcp_flags & 2))
            self.ack_count += int(bool(event.tcp_flags & 16))

        if event.http_method is not None:
            self.http_requests += 1
            if event.http_status is not None:
                if 400 <= event.http_status < 500:
                    self.http_errors_4xx += 1
                elif 500 <= event.http_status < 600:
                    self.http_errors_5xx += 1
            if event.http_url:
                self.unique_urls.add(event.http_url)

        if event.auth_success is not None:
            self.auth_attempts += 1
            if not event.auth_success:
                self.auth_failures += 1

        if event.label:
            self.labels.append(event.label)

        self.first_ts = min(self.first_ts, event.timestamp)
        self.last_ts = max(self.last_ts, event.timestamp)

    def compute_features(self) -> dict:
        """
        Compute aggregate feature values from this window bucket.

        Returns a flat dict of feature_name → float.
        Features are split into three groups matching the three encoder heads:
          - net_*   → network flow features  (Net Encoder)
          - http_*  → HTTP request features  (HTTP Encoder)
          - auth_*  → authentication features (Auth Encoder)
          - time_*  → temporal features      (Time Encoder)
        """
        duration = max(self.last_ts - self.first_ts, 1.0)  # avoid div/0

        # ── Network features ──────────────────────────────────────────────────
        # NOTE: Exactly N_NET=16 values — keep in sync with model_arch.py
        net_feats = {
            "net_num_connections": float(self.num_connections),
            "net_total_bytes_sent": self.total_bytes_sent,
            "net_total_bytes_recv": self.total_bytes_recv,
            "net_total_packets": float(self.total_packets),
            "net_unique_dst_ports": float(len(self.dst_ports)),
            "net_unique_dst_ips": float(len(self.dst_ips)),
            "net_bytes_per_sec": self.total_bytes_sent / duration,
            "net_packets_per_sec": self.total_packets / duration,
            "net_conn_per_sec": self.num_connections / duration,
            # SYN ratio: high value = port/host scan signature
            "net_syn_ratio": self.syn_count / max(sum(self.protocol_counts.values()), 1),
            # ACK ratio: complement of SYN — multi-packet established connections
            "net_ack_ratio": self.ack_count / max(sum(self.protocol_counts.values()), 1),
            "net_bytes_ratio": (
                self.total_bytes_sent
                / max(self.total_bytes_sent + self.total_bytes_recv, 1)
            ),
            # Protocol one-hot (top 4 + other)
            "net_proto_tcp": float(self.protocol_counts.get("TCP", 0)),
            "net_proto_udp": float(self.protocol_counts.get("UDP", 0)),
            "net_proto_icmp": float(self.protocol_counts.get("ICMP", 0)),
            "net_proto_other": float(
                sum(v for k, v in self.protocol_counts.items()
                    if k not in ("TCP", "UDP", "ICMP"))
            ),
        }

        # ── HTTP features ─────────────────────────────────────────────────────
        http_feats = {
            "http_requests": float(self.http_requests),
            "http_req_per_sec": self.http_requests / duration,
            "http_error_4xx_rate": self.http_errors_4xx / max(self.http_requests, 1),
            "http_error_5xx_rate": self.http_errors_5xx / max(self.http_requests, 1),
            "http_unique_urls": float(len(self.unique_urls)),
            # URL diversity per request: low = hammering same endpoint (DDoS/SQLi)
            "http_url_diversity": len(self.unique_urls) / max(self.http_requests, 1),
        }

        # ── Auth features ─────────────────────────────────────────────────────
        auth_feats = {
            "auth_attempts": float(self.auth_attempts),
            "auth_failures": float(self.auth_failures),
            "auth_failure_rate": self.auth_failures / max(self.auth_attempts, 1),
            "auth_attempts_per_sec": self.auth_attempts / duration,
        }

        # ── Temporal features ─────────────────────────────────────────────────
        import math
        hour_of_day = (self.first_ts % 86400) / 3600  # 0-24
        time_feats = {
            "time_window_duration": duration,
            "time_window_size": float(self.window_size),
            # Encode time of day cyclically so midnight ≈ 23:59
            "time_hour_sin": math.sin(2 * math.pi * hour_of_day / 24),
            "time_hour_cos": math.cos(2 * math.pi * hour_of_day / 24),
            "time_event_density": self.num_connections / self.window_size,
        }

        return {**net_feats, **http_feats, **auth_feats, **time_feats}

    def majority_label(self) -> str:
        """Return the most common ground-truth label seen in this window."""
        if not self.labels:
            return "UNKNOWN"
        return max(set(self.labels), key=self.labels.count)


class WindowStore:
    """
    Manages open window buckets for all active source IPs.

    Usage
    -----
        store = WindowStore(window_size=WINDOW_1MIN)
        for event in event_stream:
            closed = store.ingest(event)
            for feat_dict in closed:
                publish_to_kafka(feat_dict)
    """

    def __init__(self, window_size: int = WINDOW_1MIN):
        self.window_size = window_size
        # Key: (src_ip, window_start_epoch) → WindowBucket
        self._buckets: dict[tuple, WindowBucket] = {}

    def _bucket_key(self, src_ip: str, timestamp: float) -> tuple:
        """Snap a timestamp to the start of its window bucket."""
        bucket_start = int(timestamp // self.window_size) * self.window_size
        return (src_ip, bucket_start)

    def ingest(self, event: RawEvent) -> Generator[dict, None, None]:
        """
        Ingest one event.  Yields closed-window feature dicts (may be zero or
        more — a bucket closes when we see the first event in the NEXT bucket
        for the same src_ip).
        """
        key = self._bucket_key(event.src_ip, event.timestamp)

        # Close any older open buckets for this src_ip
        old_keys = [
            k for k in self._buckets
            if k[0] == event.src_ip and k != key and k[1] < key[1]
        ]
        for old_key in old_keys:
            bucket = self._buckets.pop(old_key)
            features = bucket.compute_features()
            features["src_ip"] = bucket.src_ip
            features["window_start"] = bucket.window_start
            features["window_size"] = bucket.window_size
            features["label"] = bucket.majority_label()
            yield features

        # Add to (or create) the current bucket
        if key not in self._buckets:
            self._buckets[key] = WindowBucket(
                src_ip=event.src_ip,
                window_start=key[1],
                window_size=self.window_size,
            )
        self._buckets[key].ingest(event)

    def flush_all(self) -> Generator[dict, None, None]:
        """
        Force-close all open buckets.  Call this on shutdown or end-of-file
        to emit the final (potentially incomplete) windows.
        """
        for bucket in list(self._buckets.values()):
            features = bucket.compute_features()
            features["src_ip"] = bucket.src_ip
            features["window_start"] = bucket.window_start
            features["window_size"] = bucket.window_size
            features["label"] = bucket.majority_label()
            yield features
        self._buckets.clear()

    def flush_expired(self, current_time: float) -> Generator[dict, None, None]:
        for key in list(self._buckets):
            bucket = self._buckets[key]
            if bucket.window_start + bucket.window_size + 5 <= current_time:
                del self._buckets[key]
                features = bucket.compute_features()
                features.update(src_ip=bucket.src_ip, window_start=bucket.window_start,
                                window_size=bucket.window_size, label=bucket.majority_label())
                yield features

    def evict_old(self, current_time: float) -> None:
        """Remove buckets older than MAX_EVICT_AGE_SECONDS to free memory."""
        cutoff = current_time - MAX_EVICT_AGE_SECONDS
        stale = [k for k, b in self._buckets.items() if b.window_start < cutoff]
        for k in stale:
            del self._buckets[k]

import argparse
import json
import sys
import time
from pathlib import Path

import pandas as pd
from scapy.all import IP, TCP, UDP, get_if_list, sniff
# pyrefly: ignore [missing-import]
from confluent_kafka import Producer

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.utils.feature_store import RawEvent, WindowStore
from src.utils.kafka_config import (
    PRODUCER_CONFIG,
    TOPIC_NETWORK_FLOWS,
)


def packet_callback(pkt, producer, window_store, args, feature_list, stats):
    """Callback for each packet sniffed by scapy."""
    if not IP in pkt:
        return
        
    stats['count'] += 1
    if stats['count'] % 1000 == 0:
        print(f"[CAPTURE] Sniffed {stats['count']} packets so far...", end="\r")

    # Basic packet info
    src_ip = pkt[IP].src
    dst_ip = pkt[IP].dst
    proto_val = pkt[IP].proto
    
    if proto_val == 6:
        protocol = "TCP"
        if TCP in pkt:
            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport
        else:
            src_port, dst_port = 0, 0
    elif proto_val == 17:
        protocol = "UDP"
        if UDP in pkt:
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport
        else:
            src_port, dst_port = 0, 0
    elif proto_val == 1:
        protocol = "ICMP"
        src_port, dst_port = 0, 0
    else:
        protocol = "OTHER"
        src_port, dst_port = 0, 0

    bytes_sent = len(pkt)
    
    # Create the event dictionary exactly like 1_producer.py
    event = {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "packets": 1,
        "bytes_sent": bytes_sent,
        "bytes_recv": 0.0,
        "duration": 0.0,
        "timestamp": time.time(),
        "label": args.label if args.label else "UNKNOWN",
        "row_idx": 0,
    }

    if args.live:
        # Live mode: push to Kafka
        if producer:
            producer.produce(
                topic=TOPIC_NETWORK_FLOWS,
                key=src_ip.encode(),
                value=json.dumps(event).encode(),
            )
            producer.poll(0)
    
    if args.out:
        # Offline capture mode: feed into WindowStore
        raw_event = RawEvent(
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=dst_port,
            protocol=protocol,
            bytes_sent=bytes_sent,
            bytes_recv=0.0,
            packets=1,
            timestamp=event["timestamp"],
            topic=TOPIC_NETWORK_FLOWS,
            label=event["label"]
        )
        closed_windows = list(window_store.ingest(raw_event))
        for feature_dict in closed_windows:
            feature_list.append(feature_dict)


def main():
    parser = argparse.ArgumentParser(description="Live packet sniffer and feature extractor")
    parser.add_argument("--interface", help="Network interface to sniff on")
    parser.add_argument("--list-interfaces", action="store_true", help="List available network interfaces")
    parser.add_argument("--label", help="Label for captured traffic (e.g., BENIGN, PortScan)")
    parser.add_argument("--out", help="Save extracted features to this CSV file")
    parser.add_argument("--live", action="store_true", help="Push live traffic to Kafka")
    args = parser.parse_args()

    if args.list_interfaces:
        interfaces = get_if_list()
        print("Available interfaces:")
        for idx, iface in enumerate(interfaces):
            print(f"  [{idx}] {iface}")
        sys.exit(0)

    if not args.interface:
        print("[ERROR] Must specify --interface (or --list-interfaces)")
        sys.exit(1)

    if not args.out and not args.live:
        print("[ERROR] Must specify either --out (to save CSV) or --live (to stream to Kafka)")
        sys.exit(1)

    producer = None
    if args.live:
        producer = Producer(PRODUCER_CONFIG)
        print(f"[LIVE] Connected to Kafka. Sniffing on {args.interface}...")
    
    window_store = WindowStore() if args.out else None
    feature_list = []
    stats = {'count': 0}
    
    # Handle Ctrl+C gracefully on Windows
    import signal
    stop_sniff = False

    def signal_handler(sig, frame):
        nonlocal stop_sniff
        print("\n[INFO] Stop signal received. Finishing current packets...")
        stop_sniff = True

    signal.signal(signal.SIGINT, signal_handler)

    if args.out:
        print(f"[CAPTURE] Sniffing on {args.interface}. Features will be saved to {args.out}. Label: {args.label}")
        print("Press Ctrl+C to stop capture and save file.")

    try:
        while not stop_sniff:
            sniff(
                iface=args.interface,
                prn=lambda pkt: packet_callback(pkt, producer, window_store, args, feature_list, stats),
                timeout=1.0,
                store=False
            )
    except Exception as e:
        print(f"\n[ERROR] Sniffing failed: {e}")
        print("Did you run as Administrator? (Required for Npcap/scapy)")
        sys.exit(1)

    if args.out and window_store:
        print("[CAPTURE] Flushing remaining time windows...")
        for feature_dict in window_store.flush_all():
            feature_list.append(feature_dict)
            
        if feature_list:
            df = pd.DataFrame(feature_list)
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            df.to_csv(args.out, index=False)
            print(f"[CAPTURE] Saved {len(df)} feature windows to {args.out}")
        else:
            print("[CAPTURE] No traffic captured, no file saved.")

    if producer:
        producer.flush(3)


if __name__ == "__main__":
    main()

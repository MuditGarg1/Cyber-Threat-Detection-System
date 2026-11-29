# -*- coding: utf-8 -*-
"""
src/4_decision_engine.py
=========================
Real-time threat decision engine.

What it does
------------
1. Consumes windowed feature vectors from the 'feature-vectors' Kafka topic.
2. Loads the trained encoder + classifier + anomaly head from disk.
3. Runs inference on each feature vector.
4. Applies a two-threshold decision rule:
     - If max_class_prob  >= --clf-threshold  → KNOWN_ATTACK  (labels the class)
     - Elif anomaly_score >= --anom-threshold → UNKNOWN_THREAT
     - Else                                  → BENIGN
5. Publishes a structured alert JSON to the 'alerts' Kafka topic.

Decision rule rationale
-----------------------
Using BOTH a classifier and an anomaly score is critical for a security system:

  Classifier alone:
    - Only catches attack types it was TRAINED on.
    - Novel/zero-day attacks look like BENIGN (max softmax class = benign).

  Anomaly detector alone:
    - Flags anything unusual, even legitimate traffic spikes.
    - High false-positive rate without class context.

  Combined:
    - KNOWN_ATTACK: classifier is confident about a known class.
    - UNKNOWN_THREAT: classifier is uncertain BUT anomaly score is high
      → traffic is unusual AND doesn't match any known attack type.
    - BENIGN: neither condition triggered.

Usage
-----
  python src/4_decision_engine.py
  python src/4_decision_engine.py --clf-threshold 0.7 --anom-threshold 0.6
  python src/4_decision_engine.py --models-dir models/ --offline-csv data/features.csv

SIMPLIFIED vs PRODUCTION:
  Thresholds here are fixed CLI arguments.  In production, threshold
  optimisation would be automated (e.g. maximise F2-score on a held-out
  validation set) and adjusted online based on SOC analyst feedback.
"""

from __future__ import annotations

import argparse
import json
import signal
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import torch

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.utils.kafka_config import (
    PRODUCER_CONFIG,
    TOPIC_ALERTS,
    TOPIC_FEATURE_VECTORS,
    get_consumer_config,
)
from src.utils.model_arch import (
    N_AUTH, N_HTTP, N_NET, N_TIME,
    AnomalyAutoencoder,
    ClassifierHead,
    IsolationForestDetector,
    ThreatEncoder,
    OUTPUT_DIM,
)

CONSUMER_GROUP = "decision-engine-group"
MODELS_DIR     = Path("models")

# ── Verdict constants ─────────────────────────────────────────────────────────
VERDICT_KNOWN_ATTACK   = "KNOWN_ATTACK"
VERDICT_UNKNOWN_THREAT = "UNKNOWN_THREAT"
VERDICT_BENIGN         = "BENIGN"

# ── Graceful shutdown ─────────────────────────────────────────────────────────
_running = True

def handle_signal(sig, frame):
    global _running
    print(f"\n[ENGINE] Signal {sig} received — shutting down...")
    _running = False

signal.signal(signal.SIGINT,  handle_signal)
signal.signal(signal.SIGTERM, handle_signal)


# =============================================================================
# Model loader
# =============================================================================

def load_models(models_dir: Path, device: torch.device) -> tuple:
    """
    Load all trained model components from disk.

    Returns
    -------
    encoder        : ThreatEncoder
    classifier     : ClassifierHead
    anomaly_model  : AnomalyAutoencoder OR IsolationForestDetector
    label_encoder  : sklearn LabelEncoder
    scaler         : sklearn StandardScaler
    config         : training config dict
    use_if         : bool — True if IsolationForest was used
    """
    config_path = models_dir / "training_config.json"
    if not config_path.exists():
        print(f"[ENGINE] ERROR: No training_config.json found in {models_dir}/")
        print("  -> Run 3_train_model.py first.")
        sys.exit(1)

    with open(config_path) as f:
        config = json.load(f)

    n_classes = config["n_classes"]
    use_if    = config.get("use_isolation_forest", False)

    print(f"[ENGINE] Loading models from {models_dir}/ ...")
    print(f"  n_classes={n_classes}, use_isolation_forest={use_if}")
    print(f"  classes={config['classes']}")

    # Encoder
    encoder = ThreatEncoder()
    encoder.load_state_dict(
        torch.load(models_dir / "threat_encoder.pt", map_location=device)
    )
    encoder.to(device).eval()

    # Classifier
    classifier = ClassifierHead(n_classes=n_classes)
    classifier.load_state_dict(
        torch.load(models_dir / "classifier_head.pt", map_location=device)
    )
    classifier.to(device).eval()

    # Anomaly model
    if use_if:
        anomaly_model = joblib.load(models_dir / "isolation_forest.joblib")
    else:
        anomaly_model = AnomalyAutoencoder(input_dim=OUTPUT_DIM)
        anomaly_model.load_state_dict(
            torch.load(models_dir / "autoencoder.pt", map_location=device)
        )
        anomaly_model.to(device).eval()

    label_encoder = joblib.load(models_dir / "label_encoder.joblib")
    scaler        = joblib.load(models_dir / "scaler.joblib")

    print("[ENGINE] All models loaded.")
    return encoder, classifier, anomaly_model, label_encoder, scaler, config, use_if


# =============================================================================
# Feature vector → tensors
# =============================================================================

def feat_dict_to_tensors(
    feat_dict: dict,
    scaler,
    feature_names: dict,
    device: torch.device,
) -> tuple[torch.Tensor, ...] | None:
    """
    Convert a feature vector dict (from Kafka JSON) into four modality tensors.

    Returns None if required features are missing.
    """
    try:
        net_cols  = feature_names["net"]
        http_cols = feature_names["http"]
        auth_cols = feature_names["auth"]
        time_cols = feature_names["time"]
        all_cols  = net_cols + http_cols + auth_cols + time_cols

        # Extract values in the same order the scaler was fitted on
        values = np.array(
            [float(feat_dict[c]) for c in all_cols],
            dtype=np.float32,
        ).reshape(1, -1)

        if not np.isfinite(values).all():
            raise ValueError("Non-finite feature values")

        # Apply the same scaler used during training
        values = scaler.transform(values).astype(np.float32)

        n_net  = len(net_cols)
        n_http = len(http_cols)
        n_auth = len(auth_cols)

        T = lambda arr: torch.from_numpy(arr).to(device)

        return (
            T(values[:, :n_net]),
            T(values[:, n_net:n_net + n_http]),
            T(values[:, n_net + n_http:n_net + n_http + n_auth]),
            T(values[:, n_net + n_http + n_auth:]),
        )
    except Exception as e:
        print(f"[ENGINE] Feature extraction failed: {e}")
        return None


# =============================================================================
# Decision logic
# =============================================================================

def make_decision(
    clf_probs: np.ndarray,
    anomaly_score: float,
    label_encoder,
    clf_threshold: float,
    anom_threshold: float,
    benign_label: str = "BENIGN",
) -> dict:
    """
    Apply two-threshold decision rule.

    Parameters
    ----------
    clf_probs     : (n_classes,) softmax probability array
    anomaly_score : scalar, higher = more anomalous [0, ∞] for AE, [0,1] for IF
    clf_threshold : min prob to call KNOWN_ATTACK
    anom_threshold: min score to call UNKNOWN_THREAT

    Returns a dict with verdict, class, confidence, anomaly_score.
    """
    max_prob    = float(clf_probs.max())
    pred_class  = label_encoder.classes_[clf_probs.argmax()]

    # The classifier may predict BENIGN with high confidence — that's fine
    # but we still check the anomaly score for the UNKNOWN_THREAT case.
    is_known_attack   = (max_prob >= clf_threshold) and (pred_class.upper() not in
                                                          (benign_label, "NORMAL", "UNKNOWN"))
    is_anomalous      = float(anomaly_score) >= anom_threshold

    if is_known_attack:
        verdict = VERDICT_KNOWN_ATTACK
    elif is_anomalous and not is_known_attack:
        # Classifier is uncertain BUT traffic looks anomalous
        # → likely an unknown/novel attack type
        verdict = VERDICT_UNKNOWN_THREAT
        pred_class = "UNKNOWN"
    else:
        verdict = VERDICT_BENIGN

    return {
        "verdict":       verdict,
        "class":         pred_class,
        "confidence":    round(max_prob, 4),
        "anomaly_score": round(float(anomaly_score), 4),
        "all_probs":     {
            cls: round(float(p), 4)
            for cls, p in zip(label_encoder.classes_, clf_probs)
        },
    }


# =============================================================================
# Main inference loop
# =============================================================================

@torch.no_grad()
def run_inference_loop(args):
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print(f"[ENGINE] Using device: {device}")

    models_dir = Path(args.models_dir)
    (encoder, classifier, anomaly_model,
     label_encoder, scaler, config, use_if) = load_models(models_dir, device)

    if args.anom_threshold is None:
        args.anom_threshold = config.get("anomaly_threshold") or 0.50

    # Load feature column names (to reconstruct tensors from dict keys)
    with open(models_dir / "feature_names.json") as f:
        feature_names = json.load(f)

    # ── Kafka setup ───────────────────────────────────────────────────────────
    from confluent_kafka import Consumer, Producer

    consumer = Consumer(get_consumer_config(CONSUMER_GROUP))
    consumer.subscribe([TOPIC_FEATURE_VECTORS])

    producer = Producer(PRODUCER_CONFIG)

    # ── Counters ──────────────────────────────────────────────────────────────
    stats = {VERDICT_KNOWN_ATTACK: 0, VERDICT_UNKNOWN_THREAT: 0, VERDICT_BENIGN: 0}
    total = 0

    print(f"\n[ENGINE] Listening on '{TOPIC_FEATURE_VECTORS}' ...")
    print(f"  clf_threshold={args.clf_threshold}  anom_threshold={args.anom_threshold}")
    print(f"  Alerts -> '{TOPIC_ALERTS}'\n")

    try:
        while _running:
            msg = consumer.poll(timeout=0.5)
            if msg is None:
                continue
            if msg.error():
                print(f"[ENGINE] Kafka error: {msg.error()}")
                continue

            try:
                feat_dict = json.loads(msg.value().decode("utf-8"))
            except Exception as e:
                print(f"[ENGINE] Bad JSON: {e}")
                continue

            # Convert dict → tensors
            tensors = feat_dict_to_tensors(feat_dict, scaler, feature_names, device)
            if tensors is None:
                continue

            net_t, http_t, auth_t, time_t = tensors

            # ── Forward pass ──────────────────────────────────────────────────
            fused  = encoder(net_t, http_t, auth_t, time_t)
            logits = classifier(fused)
            clf_probs = torch.softmax(logits, dim=1).cpu().numpy()[0]   # (n_classes,)

            # Anomaly score
            if use_if:
                fused_np      = fused.cpu().numpy()
                anomaly_score = float(anomaly_model.anomaly_score(fused_np)[0])
            else:
                anomaly_score = float(anomaly_model.anomaly_score(fused).cpu()[0])

            # ── Decision ──────────────────────────────────────────────────────
            decision = make_decision(
                clf_probs     = clf_probs,
                anomaly_score = anomaly_score,
                label_encoder = label_encoder,
                clf_threshold = args.clf_threshold,
                anom_threshold= args.anom_threshold,
            )

            # ── Build alert payload ───────────────────────────────────────────
            alert = {
                "timestamp":     feat_dict.get("window_start", time.time()),
                "alert_time":    time.time(),
                "src_ip":        feat_dict.get("src_ip", "unknown"),
                "window_size":   feat_dict.get("window_size", 60),
                "verdict":       decision["verdict"],
                "class":         decision["class"],
                "confidence":    decision["confidence"],
                "anomaly_score": decision["anomaly_score"],
                "all_probs":     decision["all_probs"],
                # Include some raw feature highlights for analyst context
                "net_conn_per_sec":    round(float(feat_dict.get("net_conn_per_sec", 0)), 4),
                "net_syn_ratio":       round(float(feat_dict.get("net_syn_ratio", 0)), 4),
                "auth_failure_rate":   round(float(feat_dict.get("auth_failure_rate", 0)), 4),
                "http_error_4xx_rate": round(float(feat_dict.get("http_error_4xx_rate", 0)), 4),
                # Ground-truth label (if present — for evaluation)
                "true_label":    feat_dict.get("label", ""),
            }

            # ── Publish alert ─────────────────────────────────────────────────
            producer.produce(
                topic=TOPIC_ALERTS,
                key=alert["src_ip"].encode(),
                value=json.dumps(alert).encode(),
            )
            producer.poll(0)

            # ── Console output ────────────────────────────────────────────────
            total += 1
            stats[decision["verdict"]] += 1
            verdict_colour = {
                VERDICT_KNOWN_ATTACK:   "[!]",
                VERDICT_UNKNOWN_THREAT: "[?]",
                VERDICT_BENIGN:         "OK",
            }[decision["verdict"]]

            print(
                f"{verdict_colour} [{decision['verdict']:<16}] "
                f"src={alert['src_ip']:<15}  "
                f"class={decision['class']:<20} "
                f"conf={decision['confidence']:.3f}  "
                f"anom={decision['anomaly_score']:.3f}"
            )

            if total % 50 == 0:
                print(f"\n  ── Stats after {total} alerts: "
                      f"KNOWN={stats[VERDICT_KNOWN_ATTACK]}  "
                      f"UNKNOWN={stats[VERDICT_UNKNOWN_THREAT]}  "
                      f"BENIGN={stats[VERDICT_BENIGN]} ──\n")

    finally:
        producer.flush(timeout=30)
        consumer.close()
        print(f"\n[ENGINE] Shutdown. Total alerts: {total}")
        for v, n in stats.items():
            print(f"  {v}: {n}")


def main():
    parser = argparse.ArgumentParser(
        description="Real-time threat decision engine"
    )
    parser.add_argument("--models-dir",     default="models/",
                        help="Directory containing trained model files")
    parser.add_argument("--clf-threshold",  type=float, default=0.60,
                        help="Min classifier confidence for KNOWN_ATTACK (default: 0.60)")
    parser.add_argument("--anom-threshold", type=float, default=None,
                        help="Min anomaly score for UNKNOWN_THREAT (default: model calibration or 0.50)")
    args = parser.parse_args()
    run_inference_loop(args)


if __name__ == "__main__":
    main()

# -*- coding: utf-8 -*-
"""
src/5_evaluation.py
====================
Offline evaluation of the trained model.

What it produces
----------------
  plots/confusion_matrix.png     — Normalised confusion matrix heatmap
  plots/roc_curves.png           — One-vs-Rest ROC curves per class
  plots/precision_recall.png     — Precision-Recall curves per class
  plots/anomaly_score_dist.png   — Reconstruction error distribution
                                    (benign vs attack, for threshold tuning)
  Console output: per-class P/R/F1, FPR, macro/weighted averages

Why False Positive Rate (FPR) matters MORE than raw accuracy
-------------------------------------------------------------
In a security system, the cost of a False Positive (FP) is HIGH:
  - Every FP triggers an alert that a human analyst must investigate.
  - In production SOC environments, analysts handle hundreds of alerts/day.
  - Alert fatigue — too many FPs → analysts start ignoring alerts → real
    attacks get missed (the "boy who cried wolf" effect).

Raw accuracy is misleading because security datasets are HIGHLY IMBALANCED:
  - 95% of traffic is benign.
  - A classifier that always predicts BENIGN gets 95% accuracy but catches
    zero attacks — completely useless.

FPR = FP / (FP + TN) = fraction of legitimate traffic that is falsely flagged.
  - A well-tuned system targets FPR < 1% for high-confidence verdicts.
  - Precision-Recall curves are more informative than ROC for imbalanced classes.

Usage
-----
  python src/5_evaluation.py --features-csv data/features.csv
  python src/5_evaluation.py --features-csv data/features.csv --models-dir models/

SIMPLIFIED vs PRODUCTION:
  Here we evaluate on a held-out split of the same dataset used for training.
  In production, evaluation would use a temporally separate test set (traffic
  from a different time period) to measure generalisation to concept drift.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")   # Non-interactive backend — safe for scripts
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
import torch
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    precision_recall_curve,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import label_binarize

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.utils.model_arch import (
    AnomalyAutoencoder,
    ClassifierHead,
    IsolationForestDetector,
    ThreatEncoder,
    OUTPUT_DIM,
)

MODELS_DIR = Path("models")
PLOTS_DIR  = Path("plots")


# =============================================================================
# Plotting helpers
# =============================================================================

def plot_confusion_matrix(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    class_names: list[str],
    save_path: Path,
) -> None:
    """
    Normalised confusion matrix heatmap.

    Each cell shows what fraction of the true class was predicted as each
    class. Diagonal = correct predictions (should be bright).
    Off-diagonal = errors (keep low, especially FP column for BENIGN).
    """
    cm = confusion_matrix(y_true, y_pred, normalize="true")
    fig, ax = plt.subplots(figsize=(max(8, len(class_names)), max(6, len(class_names) - 1)))
    sns.heatmap(
        cm,
        annot=True,
        fmt=".2f",
        cmap="Blues",
        xticklabels=class_names,
        yticklabels=class_names,
        ax=ax,
        linewidths=0.5,
    )
    ax.set_xlabel("Predicted label", fontsize=12)
    ax.set_ylabel("True label", fontsize=12)
    ax.set_title("Normalised Confusion Matrix\n(cell = fraction of true class)", fontsize=14)
    plt.xticks(rotation=45, ha="right")
    plt.tight_layout()
    fig.savefig(save_path, dpi=150)
    plt.close(fig)
    print(f"[EVAL] Confusion matrix -> {save_path}")


def plot_roc_curves(
    y_true_bin: np.ndarray,
    y_score: np.ndarray,
    class_names: list[str],
    save_path: Path,
) -> None:
    """One-vs-Rest ROC curves with AUC scores."""
    fig, ax = plt.subplots(figsize=(10, 7))
    cmap = plt.get_cmap("tab10")

    for i, cls in enumerate(class_names):
        if y_true_bin[:, i].sum() == 0:
            continue  # Skip classes not present in the test split
        fpr, tpr, _ = roc_curve(y_true_bin[:, i], y_score[:, i])
        try:
            auc = roc_auc_score(y_true_bin[:, i], y_score[:, i])
        except ValueError:
            auc = float("nan")
        ax.plot(fpr, tpr, color=cmap(i % 10), label=f"{cls} (AUC={auc:.3f})", linewidth=1.5)

    ax.plot([0, 1], [0, 1], "k--", linewidth=1, label="Random classifier")
    ax.set_xlabel("False Positive Rate (FPR)", fontsize=12)
    ax.set_ylabel("True Positive Rate (Recall)", fontsize=12)
    ax.set_title("One-vs-Rest ROC Curves\n(Higher AUC = better discrimination)", fontsize=14)
    ax.legend(loc="lower right", fontsize=8)
    ax.grid(alpha=0.3)
    plt.tight_layout()
    fig.savefig(save_path, dpi=150)
    plt.close(fig)
    print(f"[EVAL] ROC curves -> {save_path}")


def plot_precision_recall(
    y_true_bin: np.ndarray,
    y_score: np.ndarray,
    class_names: list[str],
    save_path: Path,
) -> None:
    """
    Precision-Recall curves per class.

    WHY USE THIS INSTEAD OF ROC FOR SECURITY?
    ROC curves can look optimistic on imbalanced datasets because the
    denominator for FPR (TN) is huge.  Precision-Recall curves directly
    show the trade-off between:
      - Precision: of all alerts raised, how many are real threats?
      - Recall:    of all real threats, how many did we catch?

    In security: maximise Recall (don't miss attacks) while keeping
    Precision high enough that analysts don't drown in false alarms.
    """
    fig, ax = plt.subplots(figsize=(10, 7))
    cmap = plt.get_cmap("tab10")

    for i, cls in enumerate(class_names):
        if y_true_bin[:, i].sum() == 0:
            continue
        precision, recall, _ = precision_recall_curve(y_true_bin[:, i], y_score[:, i])
        ax.plot(recall, precision, color=cmap(i % 10), label=cls, linewidth=1.5)

    ax.set_xlabel("Recall (True Positive Rate)", fontsize=12)
    ax.set_ylabel("Precision", fontsize=12)
    ax.set_title(
        "Precision-Recall Curves per Class\n"
        "(More informative than ROC for imbalanced security data)",
        fontsize=14
    )
    ax.legend(loc="upper right", fontsize=8)
    ax.grid(alpha=0.3)
    plt.tight_layout()
    fig.savefig(save_path, dpi=150)
    plt.close(fig)
    print(f"[EVAL] Precision-Recall -> {save_path}")


def plot_anomaly_distribution(
    scores_benign: np.ndarray,
    scores_attack: np.ndarray,
    threshold: float,
    save_path: Path,
) -> None:
    """
    Distribution of anomaly scores for benign vs attack traffic.

    Used to visually choose the anomaly threshold:
    - Set the threshold where the two distributions separate cleanly.
    - A higher threshold → fewer UNKNOWN_THREAT alerts (lower FPR).
    - A lower threshold → more UNKNOWN_THREAT alerts (higher Recall).
    """
    fig, ax = plt.subplots(figsize=(10, 5))
    bins = np.linspace(
        min(scores_benign.min(), scores_attack.min()),
        max(scores_benign.max(), scores_attack.max()),
        60,
    )
    ax.hist(scores_benign, bins=bins, alpha=0.6, color="steelblue", label="Benign traffic")
    ax.hist(scores_attack, bins=bins, alpha=0.6, color="tomato",    label="Attack traffic")
    ax.axvline(threshold, color="black", linestyle="--", linewidth=2,
               label=f"Current threshold = {threshold:.3f}")
    ax.set_xlabel("Anomaly Score (reconstruction error)", fontsize=12)
    ax.set_ylabel("Count", fontsize=12)
    ax.set_title(
        "Anomaly Score Distribution — Benign vs Attack\n"
        "(Good separation = low FPR at chosen threshold)",
        fontsize=13
    )
    ax.legend()
    ax.grid(alpha=0.3)
    plt.tight_layout()
    fig.savefig(save_path, dpi=150)
    plt.close(fig)
    print(f"[EVAL] Anomaly distribution -> {save_path}")


# =============================================================================
# Main evaluation
# =============================================================================

def main():
    parser = argparse.ArgumentParser(description="Evaluate the trained threat detection model")
    parser.add_argument("--features-csv", default="data/features.csv")
    parser.add_argument("--models-dir",   default="models/")
    parser.add_argument("--dataset",      default="cicids2017",
                        choices=["cicids2017", "nslkdd"])
    parser.add_argument("--anom-threshold", type=float, default=0.50,
                        help="Anomaly score threshold for distribution plot")
    args = parser.parse_args()

    PLOTS_DIR.mkdir(exist_ok=True)
    models_dir = Path(args.models_dir)
    device     = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    # ── Load config & metadata ────────────────────────────────────────────────
    with open(models_dir / "training_config.json") as f:
        config = json.load(f)

    with open(models_dir / "feature_names.json") as f:
        feature_names = json.load(f)

    label_encoder = joblib.load(models_dir / "label_encoder.joblib")
    scaler        = joblib.load(models_dir / "scaler.joblib")
    class_names   = list(label_encoder.classes_)
    use_if        = config.get("use_isolation_forest", False)

    # ── Load feature CSV ──────────────────────────────────────────────────────
    print(f"[EVAL] Loading features from {args.features_csv} ...")
    df = pd.read_csv(args.features_csv, low_memory=False)

    meta_cols = {"src_ip", "window_start", "window_size", "label"}
    all_cols  = (feature_names["net"] + feature_names["http"] +
                 feature_names["auth"] + feature_names["time"])

    X_all = df[all_cols].fillna(0).values.astype(np.float32)
    X_all = scaler.transform(X_all).astype(np.float32)

    labels_raw = df["label"].fillna("UNKNOWN").astype(str).str.strip().str.upper()
    y          = label_encoder.transform(labels_raw)

    benign_keywords = ["BENIGN", "NORMAL"]
    benign_mask = labels_raw.apply(lambda l: any(kw in l for kw in benign_keywords)).values

    # ── Train / test split — use same seed as training ────────────────────────
    n_net  = len(feature_names["net"])
    n_http = len(feature_names["http"])
    n_auth = len(feature_names["auth"])

    X_net  = X_all[:, :n_net]
    X_http = X_all[:, n_net:n_net + n_http]
    X_auth = X_all[:, n_net + n_http:n_net + n_http + n_auth]
    X_time = X_all[:, n_net + n_http + n_auth:]

    idx = np.arange(len(y))
    _, test_idx = train_test_split(idx, test_size=0.2, stratify=y, random_state=42)

    T = lambda a: torch.from_numpy(a[test_idx]).float().to(device)
    X_net_t  = T(X_net);  X_http_t = T(X_http)
    X_auth_t = T(X_auth); X_time_t = T(X_time)

    # ── Load models ───────────────────────────────────────────────────────────
    encoder = ThreatEncoder()
    encoder.load_state_dict(torch.load(models_dir / "threat_encoder.pt", map_location=device))
    encoder.to(device).eval()

    classifier = ClassifierHead(n_classes=len(class_names))
    classifier.load_state_dict(torch.load(models_dir / "classifier_head.pt", map_location=device))
    classifier.to(device).eval()

    if not use_if:
        anomaly_model = AnomalyAutoencoder(input_dim=OUTPUT_DIM)
        anomaly_model.load_state_dict(
            torch.load(models_dir / "autoencoder.pt", map_location=device)
        )
        anomaly_model.to(device).eval()
    else:
        anomaly_model = joblib.load(models_dir / "isolation_forest.joblib")

    # ── Inference on test set ─────────────────────────────────────────────────
    print("[EVAL] Running inference on test split ...")
    with torch.no_grad():
        fused  = encoder(X_net_t, X_http_t, X_auth_t, X_time_t)
        logits = classifier(fused)
        probs  = torch.softmax(logits, dim=1).cpu().numpy()    # (n_test, n_classes)

        if use_if:
            anom_scores = anomaly_model.anomaly_score(fused.cpu().numpy())
        else:
            anom_scores = anomaly_model.anomaly_score(fused).cpu().numpy()

    y_true = y[test_idx]
    y_pred = probs.argmax(axis=1)
    y_score= probs   # for ROC/PR curves

    # ── Console report ────────────────────────────────────────────────────────
    print("\n" + "=" * 70)
    print("PER-CLASS CLASSIFICATION REPORT")
    print("=" * 70)
    print(classification_report(
        y_true, y_pred,
        target_names=class_names,
        digits=4,
        zero_division=0,
    ))

    # ── Per-class FPR ─────────────────────────────────────────────────────────
    print("=" * 70)
    print("FALSE POSITIVE RATE (FPR) PER CLASS")
    print("=" * 70)
    print("WHY FPR MATTERS:")
    print("  FPR = FP / (FP + TN) = fraction of BENIGN traffic falsely flagged.")
    print("  High FPR -> alert fatigue -> analysts miss real attacks.\n")

    cm_raw = confusion_matrix(y_true, y_pred)
    for i, cls in enumerate(class_names):
        # FP for class i = predicted i but true != i
        fp = cm_raw[:, i].sum() - cm_raw[i, i]
        # TN for class i = all samples where true != i AND predicted != i
        tn = cm_raw.sum() - cm_raw[i, :].sum() - cm_raw[:, i].sum() + cm_raw[i, i]
        fpr_i = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        print(f"  {cls:<25} FPR = {fpr_i:.4f}  ({fp:,} false positives out of {fp+tn:,} negatives)")

    # ── Anomaly score stats ───────────────────────────────────────────────────
    print(f"\n{'=' * 70}")
    print("ANOMALY SCORE STATISTICS")
    print("=" * 70)
    test_benign_mask = benign_mask[test_idx]
    print(f"  Benign  — mean={anom_scores[test_benign_mask].mean():.4f}  "
          f"std={anom_scores[test_benign_mask].std():.4f}")
    print(f"  Attack  — mean={anom_scores[~test_benign_mask].mean():.4f}  "
          f"std={anom_scores[~test_benign_mask].std():.4f}")

    # ── Plots ─────────────────────────────────────────────────────────────────
    plot_confusion_matrix(
        y_true, y_pred, class_names,
        save_path=PLOTS_DIR / "confusion_matrix.png"
    )

    y_true_bin = label_binarize(y_true, classes=list(range(len(class_names))))
    plot_roc_curves(y_true_bin, y_score, class_names,
                    save_path=PLOTS_DIR / "roc_curves.png")
    plot_precision_recall(y_true_bin, y_score, class_names,
                          save_path=PLOTS_DIR / "precision_recall.png")

    plot_anomaly_distribution(
        scores_benign=anom_scores[test_benign_mask],
        scores_attack=anom_scores[~test_benign_mask],
        threshold=args.anom_threshold,
        save_path=PLOTS_DIR / "anomaly_score_dist.png",
    )

    print(f"\n[EVAL] All plots saved to {PLOTS_DIR}/")


if __name__ == "__main__":
    main()

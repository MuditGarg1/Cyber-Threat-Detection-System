import importlib.util
import json
from pathlib import Path

import numpy as np
import pandas as pd
import torch

spec = importlib.util.spec_from_file_location(
    "engine", "src/4_decision_engine.py"
)
engine = importlib.util.module_from_spec(spec)
spec.loader.exec_module(engine)

device = torch.device("cpu")
models = Path("models_candidate")

enc, clf, ae, le, scaler, config, use_if = engine.load_models(
    models, device
)

if use_if:
    raise RuntimeError("Expected autoencoder model")

names = json.loads(
    (models / "feature_names.json").read_text()
)

clean = pd.read_json(
    "data/benign_clean_test.jsonl",
    lines=True,
    encoding="utf-8-sig"
)

def evaluate(row):
    tensors = engine.feat_dict_to_tensors(
        row, scaler, names, device
    )
    if tensors is None:
        raise ValueError("Invalid feature vector")

    with torch.no_grad():
        fused = enc(*tensors)
        probs = torch.softmax(clf(fused), dim=1).numpy()[0]
        score = float(ae.anomaly_score(fused)[0])

    return probs, score

scores = []

print("\n===== CLEAN LAB TRAFFIC =====")

for row in clean.to_dict("records"):
    probs, score = evaluate(row)
    scores.append(score)

    print(
        row["src_ip"],
        "prediction=", le.classes_[probs.argmax()],
        "confidence=", round(float(probs.max()), 4),
        "anomaly=", round(score, 6)
    )

threshold = max(
    float(config.get("anomaly_threshold") or 0.5),
    max(scores) * 1.25
)

print("\n===== PROPOSED DEMO THRESHOLD =====")
print("Anomaly threshold:", round(threshold, 6))

df = pd.read_csv("data/final_training_set.csv")
df["label"] = df["label"].str.strip().str.upper()

print("\n===== OFFLINE CLASS CHECK =====")

for label, group in df.groupby("label"):
    sample = group.sample(
        n=min(50, len(group)), random_state=42
    )

    counts = {
        "BENIGN": 0,
        "KNOWN_ATTACK": 0,
        "UNKNOWN_THREAT": 0
    }

    for row in sample.to_dict("records"):
        probs, score = evaluate(row)

        result = engine.make_decision(
            probs, score, le, 0.60, threshold
        )

        counts[result["verdict"]] += 1

    print(label, counts)

print("\n===== CALIBRATION COMPLETE =====")
print("No existing model or source file modified.")

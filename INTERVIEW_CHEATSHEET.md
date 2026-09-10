# Interview Cheat-Sheet — Big Data Project (1 page)

Elevator pitch
- Streaming threat-detection pipeline: capture → windowed features → modality-fusion model → classifier + anomaly head → alerts.

Data flow (quick)
- Capture packets/events (scapy) → publish to Kafka topics → WindowStore aggregates per-window features → feature CSV or feature-topic → train or infer.

Tech stack (why)
- Python: unified tooling for ingestion, ML, and ops.
- Kafka (confluent-kafka): durable stream, replayability, partitioning for scale.
- PyTorch: flexible model prototyping and production conversion (TorchScript/ONNX).
- scikit-learn: preprocessing and IsolationForest baseline.

Key features (what to highlight)
- net_/http_/auth_/time_ groups — interpretable stats (counts, rates, entropy, diversity).
- StandardScaler + LabelEncoder persisted for consistent inference.

Model summary (concise)
- `ThreatEncoder`: per-modality MLPs → fusion MLP → 64-d embedding.
- `ClassifierHead`: 64→32→n_classes (cross-entropy, label smoothing).
- `AnomalyAutoencoder`: trained on benign embeddings; reconstruction MSE → anomaly score. Alternative: IsolationForest.

Why hybrid?
- Classifier for labeled, known attacks; anomaly head for novel/zero-day behaviours — balances precision with unknown detection.

Training & evaluation bullets
- Jointly train encoder+classifier; freeze encoder to train autoencoder on benign only.
- Use stratified train/val, ReduceLROnPlateau, early stopping; save scaler/label encoder.
- Metrics: per-class precision/recall/F1, confusion matrix, ROC-AUC for anomaly, precision@K.

Operational talking points
- Scale via Kafka partitions + consumer groups; batch inference; TorchScript/ONNX for low-latency serving.
- Secure Kafka with TLS/SASL; version models; canary/ shadow deployments for safety.

Common interview prompts + one-liners
- "Explain the flow": capture → Kafka → windowing → features → model → alerts.
- "Why not RNN/Transformer?": higher complexity, padding/masking, more data needed; we prioritised explainability and engineering simplicity.
- "How detect drift?": monitor feature distributions, score drift, alert rate; retrain using replayable Kafka history.

Quick commands
```bash
python src/3_train_model.py --features-csv data/final_training_set.csv --epochs 30 --batch-size 256
python src/0_live_capture.py --interface eth0 --out data/sample_features.csv --label BENIGN
```

File location
- [INTERVIEW_CHEATSHEET.md](INTERVIEW_CHEATSHEET.md#L1)

Next options
- I can expand speaker notes for each Q, or generate a printable A4 version. Which do you want?

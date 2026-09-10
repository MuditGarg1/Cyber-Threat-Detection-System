# Interview Prep — Deep Dive (Project: Real-time Threat Detection)

This comprehensive document prepares you to discuss the project in interviews. It covers the end-to-end architecture, data pipeline and features, model design and training, evaluation, deployment, operations, trade-offs, common interview questions with suggested answers, and concise speaker notes you can rehearse.

---

## 1. Executive Summary
- What the project does: ingests network/HTTP/auth events, aggregates them into fixed windows, extracts hand-engineered features per window, trains a hybrid model (multi-class classifier + anomaly detector) and runs a decision engine that emits alerts.
- Key benefits: supports detection of known attack classes (classifier) and unknown/novel anomalies (autoencoder / isolation forest), uses Kafka for decoupling and replayability, designed for incremental adoption (baseline ML with clear upgrade paths).

Use this one-line opener: "The system is a streaming threat-detection pipeline that converts raw events into windowed features, uses a compact modality-fusion neural backbone to classify known attacks, and a benign-trained anomaly head to flag novel threats." Rehearse the flow in under 30 seconds.

---

## 2. End-to-End Architecture

High-level components:
- Producers / Capture: `0_live_capture.py`, `1_producer.py` — produce raw JSON events (network flows, HTTP logs, auth events) to Kafka topics.
- Feature store: `2_consumer_features.py` and `src/utils/feature_store.py` — subscribe to raw topics, maintain per-IP or per-session WindowStore, compute aggregated numeric features for each time window.
- Model training: `3_train_model.py` — loads CSV of feature vectors, fits a shared `ThreatEncoder` + `ClassifierHead`, saves scaler and label encoder, then trains an anomaly head (autoencoder) on benign embeddings or fits an IsolationForest baseline.
- Decision engine: `4_decision_engine.py` — consumes feature vectors, runs classifier and anomaly detector, logic to combine outputs and publish alerts.
- Evaluation & dashboard: `5_evaluation.py`, `6_dashboard.py` — offline evaluation scripts and a simple monitoring UI.

Data movement:
- Raw events → Kafka topics → feature extractor consumer → windowed feature vectors → saved CSV / feature topic → training or inference consumers.

Why this architecture?
- Kafka decouples producers/consumers, supports replay for retraining, and partitions topics for scaling.
- Windowed aggregation reduces data volume and captures per-entity temporal behaviour, simplifying models to operate on fixed-size vectors rather than raw time series.

---

## 3. Feature Engineering (what, why, and examples)

Feature groups (as implemented):
- Network (`net_`): counts, byte totals, rates, port diversity, unique destination IPs, entropy metrics, packet sizes.
- HTTP (`http_`): request rate, status-code ratios, URL path diversity, user-agent variety, error rates.
- Auth (`auth_`): login attempts, success/failure rates, unique user counts, rapid retries.
- Time (`time_`): time-of-day encodings, window density, interarrival statistics.

Why aggregated windows?
- Fixed-size vectors simplify modeling and deployment; aggregated stats capture salient behavior over short time windows (e.g., port scans, failed-login bursts) without needing full sequence models.

Feature design principles to mention:
- Normalise numeric scales (use `StandardScaler` saved during training).
- Handle missing / sparse data with meaningful defaults (fillna=0) and robust statistics (ratios, entropy).
- Keep interpretability: each feature can be traced to an observable behaviour (helps debugging and feature drift analysis).

Potential interviewer follow-up: "How would you adapt features to encrypted traffic?" Answer: rely more on flow-level features (packet sizes, timings, destination diversity), TLS fingerprinting metadata, and cross-correlation with other telemetry like DNS.

---

## 4. Model Architecture & Design Choices

Shared backbone: `ThreatEncoder`
- Per-modality 2-layer MLP encoders producing embeddings (net: 64-d, http: 64-d, auth: 64-d, time: 32-d).
- Fusion MLP concatenates embeddings (224-d) → hidden (128) → output fused embedding (64-d).

Heads:
- `ClassifierHead`: 64 → 32 → n_classes (logits). Trained with CrossEntropyLoss (label_smoothing=0.1).
- `AnomalyAutoencoder`: encoder 64→32→16, decoder 16→32→64, reconstruction MSE as anomaly score.
- Alternative: `IsolationForestDetector` trained on benign fused embeddings, returns normalized anomaly score.

Why this design?
- Modality-specific encoders let the model learn specialized transforms per signal type while the fusion MLP learns cross-modal interactions.
- Small MLPs keep model size small, easing deployment and explainability.

Design alternatives and why they were not chosen (good to rehearse):
- End-to-end sequence models (RNN/Transformer) over raw packets: more expressive but require more engineering (padding, masking) and data; higher latency and complexity for production.
- Larger CNNs or ResNets on time-series: overkill for aggregated-window approach.
- Graph-based approaches correlating IPs: useful at scale but add complexity in data ingestion and storage.

---

## 5. Training Pipeline & Hyperparameters

Typical training steps:
1. Read CSV of features, split by feature groups and labels as in `3_train_model.py`.
2. Fit `StandardScaler` on full feature matrix and persist it (`scaler.joblib`).
3. Encode labels with `LabelEncoder` and persist (`label_encoder.joblib`).
4. Train encoder + classifier jointly with Adam (lr default in script), weight_decay=1e-4, CrossEntropyLoss with label smoothing 0.1.
5. Use train/val split (stratified), ReduceLROnPlateau scheduler, early stopping (patience ~7 epochs).
6. Save best weights for encoder and classifier.
7. Freeze encoder and train AnomalyAutoencoder on benign fused embeddings (MSELoss) or fit IsolationForest.

Important hyperparameters to memorize:
- Batch size (e.g., 256), epochs (e.g., 20–50), lr (e.g., 1e-3), weight_decay (1e-4), early-stop patience (7), isolation forest n_estimators (100–200), contamination (0.01–0.05).

Training checkpoints and reproducibility:
- Save `feature_names.json`, `scaler.joblib`, `label_encoder.joblib`, and model weights. Keep training logs and random seeds for reproducibility.

---

## 6. Evaluation & Metrics

Classifier metrics:
- Per-class precision, recall, F1 — important when classes are imbalanced.
- Confusion matrix — identify swapped classes or common confusions.
- Macro and micro F1 depending on whether you prioritise rare classes.

Anomaly detection metrics:
- ROC-AUC of anomaly score over known attacks vs benign.
- Precision@K and precision at fixed operating points (e.g., FPR=1%).
- Time-to-detect (latency) and detection stability over windows.

Operational metrics to highlight:
- Alert rate (alerts per minute), false-positive rate, downstream analyst MTTD/MTTR.

Thresholding strategy:
- Choose thresholds by operating constraints (max allowable FP rate), or calibrate via validation sets and choose threshold that balances recall/precision for your use-case.

---

## 7. Deployment, Serving & Scaling

Serving models:
- Lightweight inference service (Python microservice) loads `threat_encoder.pt`, `classifier_head.pt`, `autoencoder.pt` and `scaler.joblib` and processes incoming feature vectors. Optionally convert to TorchScript/ONNX for faster startup and deterministic inference.
- Decision engine consumes `feature-vectors` topic and publishes to `alerts` topic.

Scaling strategies:
- Kafka partitions + consumer group scaling for horizontal scaling of feature extractor and decision engine.
- Batch inference: group feature vectors per key to amortize model overhead.
- Model sharding: dedicate GPU instances for high-throughput inference.

Operational concerns:
- Model versioning (MLflow or simple naming convention), canary rollouts and shadow testing to validate new models without affecting production alerts.
- Monitoring: track input feature distribution (data drift), model score distributions, alert rates; use drift detectors and trigger retraining when significant shifts occur.

---

## 8. Security, Privacy & Compliance

- Secure Kafka with TLS/SASL; limit network access and use ACLs.
- Mask or obfuscate PII in logs before persistence; store minimal raw data.
- Audit model changes and data used for training; maintain datasets and versioned artifacts for compliance.

---

## 9. Trade-offs, Limitations & Future Work

Trade-offs made:
- Simpler MLP-based fusion vs more expressive sequence/attention models: prioritised explainability and lower data requirements.
- Aggregate windows vs raw time-series: reduced complexity and storage, but may lose fine-grained sequence signals.

Known limitations:
- Autoencoder may reconstruct some attack patterns if they appear frequently in training (label contamination). IsolationForest can help as a baseline.
- Per-IP windowing may miss multi-host distributed attacks unless correlation logic is added.

Potential extensions:
- Add cross-modal attention fusion (commented in `model_arch.py`) to learn interactions between modalities.
- Use VAE for probabilistic anomaly scores and more natural thresholding.
- Add a graph analytics layer to detect coordinated campaigns across IPs.

---

## 10. Interview Questions — Expanded with Suggested Answers

Q: Explain the pipeline end-to-end.
A: (30–60s) Cover capture → Kafka → windowing → features → training/inference, mention saved artifacts and alert publication.

Q: Why hybrid classifier + anomaly detector?
A: Classifier identifies known attack families with labels; anomaly detector flags novel unknown patterns. This reduces missed detections and allows triage: classifier provides actionable label, anomaly provides early warning.

Q: How do you handle class imbalance?
A: Stratified splits, label smoothing to reduce overconfidence, class-weighting or oversampling if needed, and per-class PR curves to set thresholds.

Q: How do you detect drift and when do you retrain?
A: Monitor feature distributions (KS test, population stability), model score drift, and alert rates; retrain periodically or when drift exceeds a threshold. Use replayable Kafka data to retrain from recent history.

Q: How would you deploy this to production safely?
A: Containerize inference service, use CI/CD to bake model artifacts into a versioned image, roll out via canary, monitor KPIs and roll back on regressions; use secure Kafka configuration (TLS/SASL).

Q: What metrics would you present to an SOC manager?
A: Alert precision, time-to-detect, true-positive rate for high-severity attacks, average analyst time per alert, and alert throughput.

---

## 11. Concise Speaker Notes (one-liners you can rehearse)
- "Arch: Kafka for ingestion, WindowStore for aggregation, simple MLP fusion, classifier + anomaly head." 
- "Feature groups: net/http/auth/time — engineered for interpretability and low leakage." 
- "Model design emphasises modularity: modality encoders then fusion for cross-signal learning." 
- "Anomaly head catches unknown attacks; classifier provides labelled context for triage." 
- "Production: containerised services, versioned models, canary deploys, and drift monitoring." 

---

## 12. Code Walkthrough — Files to Open in Interview
- `src/0_live_capture.py` — live capture & Kafka producer. (Show how events are structured.)
- `src/2_consumer_features.py` — windowing logic and feature calculation (open `WindowStore` class in `src/utils/feature_store.py`).
- `src/3_train_model.py` — data loading, training loops, and anomaly options (good for demonstrating training choices like label smoothing and scheduler).
- `src/utils/model_arch.py` — architecture of encoders, fusion MLP, autoencoder and classifier.
- `src/utils/kafka_config.py` — show Kafka settings and discuss production-grade security notes.

Show these files and be ready to point to where `StandardScaler`, `LabelEncoder`, and model saving happens.

---

## 13. Quick Commands (copyable)
Train locally using saved CSV:
```bash
python src/3_train_model.py --features-csv data/final_training_set.csv --epochs 30 --batch-size 256
```
Run live capture (offline mode):
```bash
python src/0_live_capture.py --interface eth0 --out data/sample_features.csv --label BENIGN
```

---

## 14. Closing Tips for Interview Delivery
- Focus on the "why" behind each design choice, not just the "what".
- Use concrete examples: describe a port-scan or brute-force login and which features pick it up.
- If asked about metrics, tie them to business impact (analyst workload, outage prevention).
- Demonstrate awareness of operational constraints: latency, explainability, and security.

---

If you want, I can now:
- Generate a one-page cheat-sheet summarising only key talking points.
- Produce slide-style bullet points or a 2-minute verbal script for explaining the system.

Saved to: [INTERVIEW_PREP_FULL.md](INTERVIEW_PREP_FULL.md)

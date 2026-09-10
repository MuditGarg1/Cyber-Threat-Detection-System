# Project — Interview Prep

This file summarizes the project from an interview perspective: end-to-end flow, technologies used and why, key implementation details, likely interview questions and sample answers, and pointers to important files.

## Project Overview
- Purpose: real-time threat detection pipeline that extracts windowed features from raw network/auth/http events, trains a hybrid model (classifier + anomaly detector), and publishes alerts.
- Data: event streams (network flows, HTTP logs, auth events) are aggregated into fixed-time windows and converted to numeric features used by models.

## End-to-end Flow (high-level)
1. Capture / Produce
   - `0_live_capture.py` captures packets (scapy) for labeled offline data or streams events to Kafka.
   - `1_producer.py` (producer mode) formats and publishes events to Kafka topics.
2. Feature extraction
   - `2_consumer_features.py` subscribes to raw topics, maintains windowing (WindowStore) and writes feature vectors (CSV or Kafka topic).
3. Training
   - `3_train_model.py` loads the feature CSV, trains `ThreatEncoder` + `ClassifierHead` (PyTorch), then trains an anomaly head:
     - Option A: `AnomalyAutoencoder` trained on benign-only embeddings.
     - Option B: `IsolationForest` (scikit-learn) on benign embeddings.
4. Decision / Inference
   - `4_decision_engine.py` consumes feature vectors, runs the saved models to produce class predictions and anomaly scores, and publishes alerts.
5. Evaluation & Dashboard
   - `5_evaluation.py` computes metrics and visualises results; `6_dashboard.py` provides a simple UI/stream for monitoring.

Refer to these core files for implementation details: [src/0_live_capture.py](src/0_live_capture.py#L1), [src/2_consumer_features.py](src/2_consumer_features.py#L1), [src/3_train_model.py](src/3_train_model.py#L1), [src/utils/model_arch.py](src/utils/model_arch.py#L1).

## Technologies Used (and rationale)
- Python: single language for data ingestion, feature engineering, ML training, and orchestration — fast prototyping and rich ecosystem.
- Kafka (confluent-kafka Python client): durable, high-throughput event bus for decoupling producers/consumers and enabling replayable streams. Chosen over RabbitMQ because Kafka is better for high-throughput, partitioned event streams and retaining history for offline training.
- Scapy: packet capture and parsing for live capture and labeled data collection (lightweight, scriptable). Alternative: libpcap wrappers or tshark — scapy is Python-native and easy to extend.
- Pandas / NumPy: tabular feature handling, CSV IO, and preprocessing.
- PyTorch: model implementation (ThreatEncoder, ClassifierHead, Autoencoder). Chosen for flexible research prototyping and familiar imperative debugging (vs TF graph-based workflows). PyTorch has concise model code, easy debugging and CPU/GPU parity.
- scikit-learn: utilities like `LabelEncoder`, `StandardScaler`, and `IsolationForest` baseline detector.
- joblib: model/estimator persistence for scikit-learn objects.
- Docker / docker-compose: reproducible deployment and running Kafka broker in containers when required.

Why not other options (short):
- TensorFlow: could be used, but PyTorch is often preferred for rapid prototyping and transparent control flow.
- Deep sequence models (RNNs/Transformers) for raw packet timeseries: more powerful but need more data and complex padding/masking. Aggregated-window features plus small MLPs are simpler to explain in interviews.
- Purely unsupervised models (e.g., IsolationForest only): faster but lack multi-class classification for known attacks — the hybrid approach gives both labelled detection and unknown-attack discovery.

## Key Components — brief definitions
- `ThreatEncoder` (src/utils/model_arch.py): per-modality small MLP encoders + fusion MLP that produces a 64-d joint embedding.
- `ClassifierHead`: small MLP mapping fused embedding to class logits; trained with cross-entropy + label smoothing.
- `AnomalyAutoencoder`: autoencoder over fused embeddings trained on benign data; reconstruction MSE is the anomaly score.
- `IsolationForestDetector`: scikit-learn wrapper providing normalized anomaly scores as an alternative to the autoencoder.
- `WindowStore` / feature_store: logic that aggregates events into fixed windows and computes the numeric feature vector per window (see [src/utils/feature_store.py](src/utils/feature_store.py#L1)).

## How to run (common commands)
Training (example):
```bash
python src/3_train_model.py --features-csv data/final_training_set.csv --epochs 20 --batch-size 256
```
Capture offline sample (example):
```bash
python src/0_live_capture.py --interface eth0 --out data/sample_features.csv --label BENIGN
```

## Interview Questions You May Be Asked
Group them by category with concise sample answers you can rehearse.

Architecture & Data Flow
- Q: Walk me through the data flow from capture to alert.
  A: Describe steps in "End-to-end Flow" briefly, mention Kafka topics for decoupling and replay.
- Q: How do you ensure data consistency and replayability?
  A: Kafka retains events; consumers can set `auto.offset.reset` and replay from earliest to rebuild features or retrain.

Modeling & ML
- Q: Why a hybrid classifier + anomaly detector?
  A: Classifier handles known attack classes; anomaly detector catches novel attacks. Hybrid reduces false negatives for unknown attacks while preserving interpretable labels for known types.
- Q: Why train the autoencoder on fused embeddings instead of raw features?
  A: Fused embeddings are lower-dimensional, semantically richer, and reduce autoencoder capacity needs. They leverage modality-specific encoders that already removed noise.
- Q: Why use label smoothing in cross-entropy?
  A: Reduces overconfidence and improves calibration on imbalanced classes.

Systems & Scaling
- Q: How would you scale this pipeline for production?
  A: Run multiple consumer instances in distinct consumer groups to scale horizontally; partition Kafka topics by source keys (src_ip) for ordering; host models behind a model-serving layer (TorchServe or a microservice) and use batching for throughput; monitor drift and trigger retraining.
- Q: How to reduce inference latency?
  A: Convert models to TorchScript/ONNX for faster loading, serve on GPU, batch predictions, or use quantization.

Evaluation & Metrics
- Q: What metrics are appropriate?
  A: For classifier: precision/recall/F1 per class, confusion matrix, AUC. For anomaly detector: ROC-AUC of anomaly score on known attacks, precision@K, detection latency.
- Q: How to set anomaly thresholds?
  A: Calibrate on a validation set of benign+attack mixtures — choose threshold via target false-positive rate or by maximizing F1 for a desired operating point.

Security & Ops
- Q: How to secure Kafka in production?
  A: Use TLS + SASL authentication, network ACLs, encrypt data-at-rest for brokers; store secrets in a vault.
- Q: How to make model updates safe?
  A: Canary deployments, shadow testing, A/B tests, rollback on performance regression, and model versioning (MLflow or similar).

Troubleshooting & Extensions (good follow-ups)
- How to debug model performance drop? Check data drift (feature distributions), retrain on newer data, validate feature pipeline, ensure scaler/label encoder versions match saved models.
- Extensions: add cross-modal attention for richer fusion, replace autoencoder with VAE for probabilistic scores, add streaming feature drift detection (Evidently), integrate an ML registry.

## Files to reference during interview
- [src/0_live_capture.py](src/0_live_capture.py#L1) — packet capture and Kafka producer example.
- [src/2_consumer_features.py](src/2_consumer_features.py#L1) — WindowStore ingestion and feature extraction.
- [src/3_train_model.py](src/3_train_model.py#L1) — full training flow, scaler/encoder persistence, anomaly options.
- [src/utils/model_arch.py](src/utils/model_arch.py#L1) — model definitions and alternatives (attention comment).
- [src/utils/kafka_config.py](src/utils/kafka_config.py#L1) — Kafka configuration and notes about production settings.

---
If you want, I can:
- Add concise speaker notes for each interview question (one-liners you can rehearse).
- Produce a shorter one-page cheat-sheet (single A4 page) summarising talking points.

Saved to: [INTERVIEW_PREP.md](INTERVIEW_PREP.md)

# Real-Time Cyber Threat Detection System

> **Kafka + Multi-Modal AI pipeline** for detecting known and unknown network attacks in near real-time.

---

## Architecture Overview

```
CSV Dataset
    │
    ▼  (1_producer.py)
┌─────────────────────────────────────────────┐
│  Kafka Topics                               │
│  ┌──────────────┐  ┌───────────────┐        │
│  │  http-logs   │  │network-flows  │  ...   │
│  └──────┬───────┘  └───────┬───────┘        │
└─────────┼──────────────────┼────────────────┘
          │  (2_consumer_features.py)
          ▼
    [Sliding Window Feature Extraction]
          │
          ▼  (feature-vectors topic)
    [3_train_model.py]  ◄── Offline Training
          │
          ▼  (models/ weights)
    [4_decision_engine.py]  ◄── Live Inference
          │
          ├── KNOWN_ATTACK   ──►
          ├── UNKNOWN_THREAT ──►  alerts topic  ──► [6_dashboard.py]
          └── BENIGN         ──►
```

### Model Architecture

```
HTTP features  (6-d)  ──► HTTPEncoder  ──► 64-d ─┐
Network feats  (16-d) ──► NetEncoder   ──► 64-d  ├──► FusionMLP ──► 64-d fused embedding
Auth features  (4-d)  ──► AuthEncoder  ──► 64-d  ┤                       │
Temporal feats (5-d)  ──► TimeEncoder  ──► 32-d ─┘              ┌────────┴─────────┐
                                                          ClassifierHead    AnomalyAutoencoder
                                                          (known attacks)   (novel threats)
```

---

## Prerequisites

| Requirement | Version |
|---|---|
| Python | 3.10+ |
| Docker Desktop | Any recent version |
| Git | For cloning |

---

## Quick Start

### Step 0 — Clone and set up the environment

```powershell
# Navigate to your project directory
cd "c:\Users\mudit\OneDrive\Desktop\Python\Big Data"

# Activate virtual environment (already created)
.venv\Scripts\activate

# Install all dependencies
pip install -r requirements.txt
```

---

### Step 1 — Start Kafka (Docker)

```powershell
docker compose up -d
```

Wait ~20 seconds for Kafka to become healthy, then verify:

```powershell
docker compose ps
```

All three services (`zookeeper`, `kafka`, `kafka-ui`) should show **Up**.

📊 **Optional:** Open Kafka UI in your browser: http://localhost:8080

---

### Step 2 — Get Your Dataset

**Option A — Download a real dataset** (see [data/README_data.md](data/README_data.md))

**Option B — Generate synthetic data for testing** (no download needed):

```powershell
python data/generate_sample.py --rows 10000 --out data/sample_features.csv
```

This creates `data/sample_features.csv` with 7 attack classes — ready for training.

> ⚡ **Skip Steps 3 & 4 when using synthetic data** — the generator writes feature vectors directly (no Kafka needed). Jump straight to Step 5.

---

### Step 3 — Stream the Dataset through Kafka

```powershell
# CICIDS2017 (default)
python src/1_producer.py --file data/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv --delay 0.01

# NSL-KDD
python src/1_producer.py --file data/KDDTrain+.txt --dataset nslkdd --delay 0.01

# Test with dry-run first (no Kafka needed)
python src/1_producer.py --file data/yourfile.csv --dry-run
```

**Key flags:**
| Flag | Default | Description |
|---|---|---|
| `--delay` | 0.01 | Seconds between messages (0.01 = 100 rec/s) |
| `--dataset` | cicids2017 | Dataset format |
| `--max-rows` | all | Stop after N rows |
| `--dry-run` | off | Validate CSV without Kafka |

---

### Step 4 — Run the Feature Extractor (new terminal)

```powershell
.venv\Scripts\activate

# Live mode (reads from Kafka, writes features back to Kafka)
python src/2_consumer_features.py

# Offline mode — also saves features to CSV for training
python src/2_consumer_features.py --offline-csv data/features.csv
```

Wait until the producer finishes, then press **Ctrl+C** to stop the consumer and flush remaining windows.

---

### Step 5 — Train the Model

```powershell
# On synthetic data
python src/3_train_model.py --features-csv data/sample_features.csv

# On real extracted features
python src/3_train_model.py --features-csv data/features.csv --dataset cicids2017

# Use Isolation Forest instead of Autoencoder (simpler, easier to explain)
python src/3_train_model.py --features-csv data/features.csv --use-isolation-forest
```

**Key flags:**
| Flag | Default | Description |
|---|---|---|
| `--epochs` | 20 | Classifier training epochs |
| `--ae-epochs` | 30 | Autoencoder training epochs |
| `--batch-size` | 512 | Batch size |
| `--lr` | 0.001 | Learning rate |

Saved files in `models/`:
```
models/
├── threat_encoder.pt
├── classifier_head.pt
├── autoencoder.pt          (or isolation_forest.joblib)
├── label_encoder.joblib
├── scaler.joblib
├── feature_names.json
└── training_config.json
```

---

### Step 6 — Start the Decision Engine (new terminal)

```powershell
.venv\Scripts\activate
python src/4_decision_engine.py
```

Reads from `feature-vectors` topic, runs inference, publishes to `alerts` topic.

Tune thresholds based on your evaluation results:

```powershell
python src/4_decision_engine.py --clf-threshold 0.70 --anom-threshold 0.55
```

**Decision rule:**
```
max_class_prob  >= clf-threshold   → KNOWN_ATTACK  (+ class name)
anomaly_score   >= anom-threshold  → UNKNOWN_THREAT (novel attack)
otherwise                          → BENIGN
```

---

### Step 7 — Open the Dashboard (new terminal)

```powershell
.venv\Scripts\activate
streamlit run src/6_dashboard.py
```

Opens at **http://localhost:8501** — live updating alert table, attack distribution chart, and anomaly score timeline.

---

### Step 8 — Run Evaluation

```powershell
python src/5_evaluation.py --features-csv data/sample_features.csv
```

Outputs saved to `plots/`:
- `plots/confusion_matrix.png`
- `plots/roc_curves.png`
- `plots/precision_recall.png`
- `plots/anomaly_score_dist.png`

---

## Running All Steps at Once (PowerShell)

For a quick end-to-end test with synthetic data:

```powershell
# 1. Start Kafka
docker compose up -d
Start-Sleep -Seconds 20

# 2. Generate synthetic features
python data/generate_sample.py --rows 10000 --out data/sample_features.csv

# 3. Train the model
python src/3_train_model.py --features-csv data/sample_features.csv

# 4. Evaluate
python src/5_evaluation.py --features-csv data/sample_features.csv

# 5. In separate terminals, run the pipeline:
# Terminal A: python src/2_consumer_features.py
# Terminal B: python src/4_decision_engine.py
# Terminal C: python src/1_producer.py --file data/yourfile.csv
# Terminal D: streamlit run src/6_dashboard.py
```

---

## Project Structure

```
Big Data/
├── data/
│   ├── README_data.md          Dataset download instructions
│   └── generate_sample.py      Synthetic data generator
├── src/
│   ├── 1_producer.py           Kafka producer (CSV → topics)
│   ├── 2_consumer_features.py  Feature extraction (topics → feature-vectors)
│   ├── 3_train_model.py        Model training
│   ├── 4_decision_engine.py    Live inference + alert publishing
│   ├── 5_evaluation.py         Metrics + plots
│   ├── 6_dashboard.py          Streamlit live dashboard
│   └── utils/
│       ├── kafka_config.py     Kafka topic names + connection config
│       ├── feature_store.py    Windowed feature accumulator
│       └── model_arch.py       PyTorch model classes (all components)
├── models/                     Saved model weights (created after training)
├── plots/                      Evaluation plots (created after evaluation)
├── docker-compose.yml          Kafka + Zookeeper + Kafka UI
├── requirements.txt
└── README.md
```

---

## Kafka Topics

| Topic | Producer | Consumer | Content |
|---|---|---|---|
| `http-logs` | 1_producer | 2_consumer | Raw HTTP event JSON |
| `network-flows` | 1_producer | 2_consumer | Raw network flow JSON |
| `auth-events` | 1_producer | 2_consumer | Raw auth event JSON |
| `feature-vectors` | 2_consumer | 4_decision | Windowed feature vector JSON |
| `alerts` | 4_decision | 6_dashboard | Verdict alert JSON |

---

## Troubleshooting

### Kafka connection refused
```
KafkaException: [Error -195] Local: Broker transport failure
```
→ Kafka isn't running. Run `docker compose up -d` and wait 20 seconds.

### `venv\Scripts\activate` fails on PowerShell
```powershell
# Use the .venv folder (already created)
.venv\Scripts\activate
```

### `assert len(net_cols) == N_NET` fails during training
→ Feature column count mismatch. This happens if the CSV was generated with a different version of `feature_store.py`. Delete `data/features.csv`, regenerate with `generate_sample.py`, or re-run the consumer.

### Dashboard shows "Waiting for alerts..."
→ Make sure `4_decision_engine.py` is running AND the `feature-vectors` topic has data (check Kafka UI at http://localhost:8080).

### Training is very slow
→ The model trains on CPU by default. For 10,000 rows it should complete in < 2 minutes. If it's slower, reduce `--batch-size 128` and `--epochs 10`.

---

## Simplified vs Production Comparison

| This Demo | Production Equivalent |
|---|---|
| In-memory window store | Apache Flink / Kafka Streams stateful operators |
| CSV → Kafka producer | Filebeat / Fluentd / eBPF kernel probes |
| Local Kafka (Docker) | Confluent Cloud / Amazon MSK (TLS + SASL auth) |
| Model weights on disk | MLflow Model Registry / Seldon / BentoML |
| Fixed CLI thresholds | Online threshold tuning with SOC feedback loop |
| Streamlit dashboard | Grafana + Elasticsearch SIEM |
| Single-machine training | Distributed training with Ray or Spark MLlib |
| No concept drift handling | Evidently AI / Alibi Detect for drift monitoring |

---

## Understanding the Model Components

| Component | File | Purpose |
|---|---|---|
| `NetEncoder` | `model_arch.py` | Encodes network flow features → 64-d embedding |
| `HTTPEncoder` | `model_arch.py` | Encodes HTTP request features → 64-d embedding |
| `AuthEncoder` | `model_arch.py` | Encodes auth attempt features → 64-d embedding |
| `TimeEncoder` | `model_arch.py` | Encodes temporal context → 32-d embedding |
| `FusionMLP` | `model_arch.py` | Fuses all 4 embeddings → 64-d joint representation |
| `ClassifierHead` | `model_arch.py` | Predicts known attack class (softmax, cross-entropy) |
| `AnomalyAutoencoder` | `model_arch.py` | Reconstruction error → anomaly score (benign-only training) |
| `IsolationForestDetector` | `model_arch.py` | sklearn alternative to autoencoder |

---

## Why This Catches Novel Attacks

The classifier alone can only detect attack **types it was trained on**.

The autoencoder is trained **only on benign traffic**, so it learns what "normal" looks like. When it encounters attack traffic it hasn't seen, it can't reconstruct it well → **high reconstruction error → UNKNOWN_THREAT verdict**.

This is the key advantage of the dual-head design: the system can flag zero-day attacks without having labelled examples of them.

---

## License

This project is for educational and research purposes.

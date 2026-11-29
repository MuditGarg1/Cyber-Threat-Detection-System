# Architecture Choices Q&A

## 1. Why did you choose an event-driven microservices architecture instead of a monolithic script?
**Interviewer:** "Why didn't you just write a single monolithic script that captures packets, extracts features, and calls the PyTorch model directly?"

**Situation:** Packet capture operates at hardware speeds (thousands of frames per second), feature extraction operates on 60-second time windows, and deep learning model inference is computationally expensive.
**Task:** Prevent computational bottlenecks in ML inference from blocking live packet sniffing and causing packet drops.
**Action:** I separated the system into decoupled microservices connected by Apache Kafka topics (`network-flows`, `feature-vectors`, `alerts`). Each service runs as an independent OS process.
**Result:** The packet sniffer runs at full wire speed without waiting for ML predictions. If the ML inference engine crashes or experiences GPU throttling, Kafka safely queues incoming feature vectors on disk until the service recovers.

## 2. Why did you choose PyTorch for tabular threat detection over standard scikit-learn algorithms?
**Interviewer:** "For tabular network feature vectors, why use Deep Learning (PyTorch) instead of Random Forest or XGBoost?"

**Situation:** Classical algorithms like Random Forest excel at supervised classification of known attacks, but fail to detect zero-day attacks and cannot easily process multi-modal feature embeddings.
**Task:** Build a single architecture that supports both supervised threat classification and unsupervised zero-day anomaly detection.
**Action:** I designed a custom multi-head PyTorch neural network containing a `ThreatEncoder`, a `ClassifierHead` (supervised MLP), and an `AnomalyAutoencoder` (unsupervised reconstruction model).
**Result:** PyTorch's dynamic graph support allowed combining supervised learning (for classifying known threats like DDoS and PortScan) with unsupervised learning (Autoencoder reconstruction loss for detecting novel zero-day threats) in a single integrated neural network.

*Code Reference (`src/utils/model_arch.py`):*
```python
class ThreatEncoder(nn.Module):
    def __init__(self):
        super().__init__()
        self.net_branch  = nn.Sequential(nn.Linear(N_NET, 32), nn.ReLU(), nn.BatchNorm1d(32))
        self.http_branch = nn.Sequential(nn.Linear(N_HTTP, 32), nn.ReLU(), nn.BatchNorm1d(32))
        self.auth_branch = nn.Sequential(nn.Linear(N_AUTH, 32), nn.ReLU(), nn.BatchNorm1d(32))
        self.time_branch = nn.Sequential(nn.Linear(N_TIME, 32), nn.ReLU(), nn.BatchNorm1d(32))
        # Concatenate 4 modalities into a single 128-dim fused embedding
        self.fuse = nn.Sequential(nn.Linear(128, OUTPUT_DIM), nn.ReLU())
```

## 3. Why use Streamlit + Redis for the Security Operations Center (SOC) dashboard instead of React + Node.js?
**Interviewer:** "Why Streamlit and Redis instead of a traditional React frontend with an Express backend?"

**Situation:** Building a full React/Node.js web application requires maintaining separate JS/TS build pipelines, WebSockets, state stores, and REST endpoints, slowing down AI prototype iteration.
**Task:** Build an interactive, real-time security dashboard rapidly within a pure Python environment.
**Action:** I paired Streamlit (for Python UI rendering) with Redis (for state management). A background thread in `6_dashboard.py` or the standalone `7_redis_consumer.py` fetches alerts from Kafka and pushes them to Redis. Streamlit reads from Redis in milliseconds.
**Result:** Delivered a responsive SOC dashboard featuring live alert feeds, threat filters, and interactive Altair charts in under 400 lines of clean Python code.

## 4. What design patterns did you apply in the backend codebase?
**Interviewer:** "What software design patterns did you implement in this project?"

**Situation:** Production AI pipelines require clean abstraction, maintainability, and extensible code structure.
**Task:** Apply standard software engineering design patterns to the codebase.
**Action:** I implemented several classic design patterns:
1. **Producer-Consumer Pattern:** Used across Kafka topics to decouple packet capture, feature extraction, and ML decision processes.
2. **Strategy Pattern:** In `3_train_model.py`, the anomaly detection head can be swapped between `AnomalyAutoencoder` (Deep Learning) and `IsolationForestDetector` (Scikit-Learn) based on configuration flags.
3. **Singleton / Factory Pattern:** In `src/utils/kafka_config.py`, configuration helper functions (`get_consumer_config()`, `get_producer_config()`) standardize client initialization.
**Result:** The codebase is modular, readable, and easy to extend with new ML algorithms or data sinks.

## 5. How do you decouple the data ingestion layer from the AI inference engine?
**Interviewer:** "How do you guarantee that changes to the packet sniffer don't break the ML decision engine?"

**Situation:** Network protocol definitions or sniffer libraries may change over time.
**Task:** Decouple data ingestion from ML model execution.
**Action:** I established an intermediate standardized data representation layer (`2_consumer_features.py`). The sniffer outputs raw packet JSON. The Feature Extractor aggregates these into a fixed 34-element feature vector with explicit column schemas documented in `feature_names.json`.
**Result:** The ML Decision Engine consumes strictly validated 34-dim vectors. Changes to Scapy, interface bindings, or raw packet formats in `0_live_capture.py` do not affect the PyTorch inference code as long as the 34-dim feature contract is maintained.

## 6. Why did you choose a multi-modal feature representation instead of flattening all features into a single array?
**Interviewer:** "Why split features into Net, HTTP, Auth, and Time groups inside `ThreatEncoder`?"

**Situation:** Flattening 34 heterogeneous features into a single dense layer can cause dominant features (e.g. large byte counts) to mask subtle categorical signals (e.g. HTTP status codes or TCP flags).
**Task:** Preserve local domain relationships across different feature types.
**Action:** In `ThreatEncoder` (`src/utils/model_arch.py`), I partitioned the 34 features into 4 distinct modality sub-networks (`net_branch`, `http_branch`, `auth_branch`, `time_branch`). Each branch processes its domain features into a 32-dim sub-embedding with BatchNorm before concatenation into a 128-dim fused representation.
**Result:** Improves gradient flow during backpropagation and enhances classification accuracy across diverse attack vectors.

## 7. How does the pipeline handle backpressure when ML model inference runs slower than packet ingestion?
**Interviewer:** "What happens if packet ingestion produces 10,000 packets/sec but feature extraction processes only 5,000/sec?"

**Situation:** Consumer execution bottlenecks create message buildup and memory pressure on producers.
**Task:** Manage system backpressure gracefully without dropping data.
**Action:** Apache Kafka handles backpressure natively. Consumers pull data from Kafka when ready, rather than having producers push data. If `2_consumer_features.py` falls behind, Kafka queues unprocessed messages in topic log segments on disk up to the configured retention limit (`retention.ms`).
**Result:** The packet sniffer continues executing at full wire speed without blocking, while Kafka safely buffers unprocessed events.

## 8. How would you deploy this system on Kubernetes (K8s) for high availability and auto-scaling?
**Interviewer:** "How would you containerize and scale this project on a Kubernetes cluster?"

**Situation:** Single-instance microservices on a single host create single points of failure and cannot scale beyond one machine's CPU/RAM limits.
**Task:** Plan a cloud-native Kubernetes deployment architecture.
**Action:**
1. Package each Python microservice (`0_live_capture`, `2_consumer_features`, `4_decision_engine`, `6_dashboard`) into separate OCI Docker images.
2. Deploy Kafka using Strimzi Kafka Operator on Kubernetes.
3. Use Kubernetes **KEDA (Kubernetes Event-driven Autoscaling)** to auto-scale `2_consumer_features` and `4_decision_engine` Deployment replicas based on Kafka consumer lag metrics.
**Result:** Provides horizontal auto-scaling and high availability across multi-node cloud clusters.

## 9. Why did you choose daemon threads for Streamlit background Kafka consumption?
**Interviewer:** "In `6_dashboard.py`, why run the Kafka consumer in a daemon thread?"

**Situation:** Streamlit's execution model re-executes the entire script file whenever a user interacts with a widget. Starting a blocking Kafka loop directly in the main thread would freeze the UI permanently.
**Task:** Run Kafka consumption concurrently alongside the Streamlit UI script.
**Action:** I spawned the Kafka consumer inside a Python `threading.Thread(target=kafka_consumer_thread, daemon=True)`. Setting `daemon=True` ensures the thread automatically terminates when the main Streamlit process shuts down.
**Result:** Allows continuous background message consumption into a thread-safe `deque` without blocking Streamlit's UI rendering cycle.

*Code Reference (`src/6_dashboard.py`):*
```python
def start_kafka_thread() -> None:
    global _consumer_started
    if not _consumer_started:
        t = threading.Thread(target=kafka_consumer_thread, daemon=True)
        t.start()
        _consumer_started = True
```

## 10. What are the trade-offs of using 60-second sliding windows vs fixed non-overlapping tumbling windows?
**Interviewer:** "Why use sliding windows instead of simple 60-second tumbling windows?"

**Situation:** Tumbling windows evaluate traffic only at discrete 60-second boundaries (e.g. 12:00, 12:01), missing attack patterns that cross window boundaries (e.g. an attack starting at 12:00:45 and ending at 12:01:15).
**Task:** Capture time-boundary-spanning attack signatures.
**Action:** I evaluated sliding windows vs tumbling windows. A sliding window updates continuously as new packets arrive, capturing cross-boundary bursts.
**Result:** Sliding windows eliminate boundary blindness, ensuring attacks spanning across fixed time boundaries are detected immediately.

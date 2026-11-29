# Project Overview & System Design

## 1. Can you give me a high-level overview of this project?
**Interviewer:** "Walk me through what this project does from end to end."

**Situation:** Traditional signature-based Intrusion Detection Systems (IDS) fail to detect novel zero-day attacks, while purely ML-based batch systems suffer from high detection latency and poor state management.
**Task:** Build an end-to-end, real-time cyber threat detection pipeline capable of capturing live network traffic, aggregating flow features, and classifying threats using deep learning—all within a microservices architecture.
**Action:** I built a pipeline with four decoupled microservice stages using Apache Kafka as the message bus:
1. **Live Capture (`0_live_capture.py`)**: Uses Scapy to sniff raw network packets off the wire and publishes JSON payloads to Kafka topic `network-flows`.
2. **Feature Extractor (`2_consumer_features.py`)**: Consumes raw packets, groups them by 5-tuple IP/Port flows, and calculates 34 statistical features over 60-second sliding windows using an in-memory `WindowStore`.
3. **Decision Engine (`4_decision_engine.py`)**: Consumes feature vectors and runs PyTorch multi-modal deep learning models (`ThreatEncoder`, `ClassifierHead`, `AnomalyAutoencoder`).
4. **SOC Dashboard (`6_dashboard.py`)**: A Streamlit web UI backed by Redis caching (`7_redis_consumer.py`) displaying live threat alerts, anomaly scores, and top attacker metrics.
**Result:** The system processes live attack traffic (e.g., Kali Linux Nmap/DDoS attacks) and displays real-time verdicts on the SOC dashboard with sub-second latency after window closure.

## 2. What was the most challenging part of building this system?
**Interviewer:** "What was the hardest technical hurdle you overcame?"

**Situation:** Bridging the gap between raw, unstructured packet streams and machine learning tensor inputs. ML models expect a fixed 34-dimensional vector, but network traffic arrives as an irregular stream of individual ethernet frames.
**Task:** Transform raw packets into structured ML features in real time without memory leaks or race conditions.
**Action:** I created a custom in-memory state management system called `WindowStore` in `src/utils/feature_store.py`. It hashes packets into flow buckets keyed by `(src_ip, dst_ip, src_port, dst_port, protocol)`. It maintains running aggregates (bytes, packets, TCP flags) until `timestamp >= start_time + 60s`. When expired, it calculates rate metrics (e.g., bytes/sec) and emits the 34-dim feature vector to Kafka.
**Result:** Enabled live streaming inference on real network hardware, matching the feature format of offline training datasets like CIC-IDS-2017.

## 3. High-Level Design (HLD)
```
  [ Kali Linux Attacker ] ---> [ Ubuntu Target Server ]
                                       | (Port Mirroring)
                                       v
                             [ 0_live_capture.py (Scapy) ]
                                       |
                                       v  (Topic: network-flows)
                             [   Apache Kafka Broker   ]
                                       |
                                       v  (Topic: network-flows)
                             [ 2_consumer_features.py ] (WindowStore 60s)
                                       |
                                       v  (Topic: feature-vectors)
                             [ 4_decision_engine.py ] (PyTorch AI)
                                       |
                                       v  (Topic: alerts)
                             [ 7_redis_consumer.py ]
                                       |
                                       v
                             [    Redis Cache Store   ]
                                       |
                                       v
                             [ 6_dashboard.py (Streamlit UI) ]
```

### High-Level Architecture Diagram
![High-Level Design Architecture Diagram](file:///c:/Users/mudit/OneDrive/Desktop/Python/Cyber%20Threat%20Detection%20System/interview_qna/hld_diagram.png)

```mermaid
graph TD
    subgraph Network Layer
        K[Kali Linux Attacker] -->|Packets| U[Ubuntu Target]
    end
    
    subgraph Host Machine
        LC[0_live_capture.py <br> Scapy/Npcap]
    end
    
    subgraph Message Broker Docker
        T1[(Topic: network-flows)]
        T2[(Topic: feature-vectors)]
        T3[(Topic: alerts)]
    end
    
    subgraph Data & AI Microservices
        FE[2_consumer_features.py <br> 60s Sliding Window]
        DE[4_decision_engine.py <br> PyTorch Models]
        RC[7_redis_consumer.py <br> Cache Worker]
    end
    
    subgraph Presentation Layer
        R[(Redis Cache)]
        D[6_dashboard.py <br> Streamlit UI]
    end

    U -.->|Port Mirroring| LC
    LC -->|Raw JSON Packets <br> Thousands/sec| T1
    T1 --> FE
    FE -->|34-Dim Vectors <br> Every 60s| T2
    T2 --> DE
    DE -->|Threat Verdicts| T3
    T3 --> RC
    RC -->|lpush / ltrim| R
    R -->|lrange| D
```

## 4. Low-Level Design (LLD): ML Decision Engine Architecture

### Low-Level Neural Network Architecture Diagram
![Low-Level Neural Network Architecture Diagram](file:///c:/Users/mudit/OneDrive/Desktop/Python/Cyber%20Threat%20Detection%20System/interview_qna/lld_diagram.png)

```mermaid
graph TD
    Input[34-Dim Feature Vector] --> Split
    
    subgraph ThreatEncoder PyTorch
        Split -->|Network Features| NetDense[Dense Layer]
        Split -->|HTTP Features| HttpDense[Dense Layer]
        Split -->|Auth Features| AuthDense[Dense Layer]
        Split -->|Time Features| TimeDense[Dense Layer]
        NetDense --> Concat
        HttpDense --> Concat
        AuthDense --> Concat
        TimeDense --> Concat
        Concat --> Fused[Fused Embedding 128-dim]
    end
    
    subgraph Multi-Head Inference
        Fused -->|Supervised Learning| Classifier[ClassifierHead MLP]
        Fused -->|Unsupervised Learning| Autoencoder[AnomalyAutoencoder]
    end
    
    Classifier -->|Argmax| Pred[Threat Category Label <br> DDOS, PORTSCAN, BENIGN]
    Autoencoder -->|MSE Loss vs Input| Score[Anomaly Score Float]
    
    Pred --> OutputJSON
    Score --> OutputJSON[Final Alert JSON to Kafka]
```

## 5. How does the system transition from raw unorganized packets to structured ML feature vectors?
**Interviewer:** "Detail the exact sequence of data transformations from raw byte capture to tensor input."

**Situation:** Raw network packets arrive as binary buffers containing Ethernet headers, IP headers, and TCP/UDP payloads.
**Task:** Convert binary network frames into standardized floating-point tensors suitable for PyTorch model execution.
**Action:**
1. `0_live_capture.py` parses binary frames using Scapy into a JSON dictionary (`src_ip`, `dst_ip`, `length`, `flags`).
2. `2_consumer_features.py` feeds JSON fields into `WindowStore`, updating flow stats over 60 seconds.
3. `extract_features()` normalizes totals into rates (e.g., `bytes_per_sec = total_bytes / duration`).
4. `4_decision_engine.py` applies `StandardScaler.transform()` using parameters fit during training to produce zero-mean, unit-variance PyTorch tensors (`torch.FloatTensor`).
**Result:** Ensures raw packets are mathematically transformed into identical scaling parameters used during ML training.

## 6. How do you ensure sub-second latency from detection to dashboard display?
**Interviewer:** "Once a 60-second window closes, how long does it take for an alert to show up on screen?"

**Situation:** Security analysts require near-instantaneous notification once a threat window closes.
**Task:** Minimize end-to-end processing latency across microservices.
**Action:** 
1. Kafka topics use low-latency consumer poll timeouts (`poll(timeout=0.1)`).
2. PyTorch model inference executes on GPU or optimized CPU in batch sizes of 1 (`< 5ms` per vector).
3. `7_redis_consumer.py` uses direct in-memory `lpush` (`< 1ms`).
4. Streamlit UI polls Redis via auto-refresh every 2 seconds.
**Result:** Total latency from window completion to UI rendering is under 500 milliseconds.

## 7. What happens if the Live Capture component drops packets due to high CPU load?
**Interviewer:** "If the Python sniffer drops packets under heavy traffic, how does that impact detection?"

**Situation:** Python user-space packet sniffing can experience packet drops when kernel socket buffers overflow during heavy network spikes.
**Task:** Maintain detection reliability under packet drop conditions.
**Action:** Feature extraction relies on statistical ratios (e.g., `syn_flag_count / total_packets`, `bytes/sec`) rather than exact hardcoded packet counts.
**Result:** Even if 10% of raw packets are dropped by the OS buffer, the overall statistical ratios of an attack (like high SYN flag percentage during a PortScan) remain distinct, allowing the PyTorch model to correctly classify the threat.

## 8. How does the system distinguish between benign heavy traffic (video streaming) and malicious traffic (DDoS)?
**Interviewer:** "A user watching a 4K video stream generates huge bandwidth. How do you avoid false positive DDoS alerts?"

**Situation:** High byte counts occur in both legitimate high-bandwidth connections (Netflix) and volumetric DDoS attacks.
**Task:** Differentiate legitimate high-volume traffic from malicious traffic.
**Action:** The model evaluates multi-dimensional feature combinations:
- **Video Stream:** High byte count, large average packet size (~1500 bytes), balanced TCP ACK/data ratio, low packet rate count.
- **DDoS Attack:** High byte count, small average packet size (~64 bytes), extremely high packet rate (`pkts_per_sec`), abnormal TCP flag ratios (high SYN or RST).
**Result:** The multi-modal ThreatEncoder evaluates packet size distribution and flag ratios simultaneously, preventing high-bandwidth benign video streams from triggering DDoS alerts.

## 9. How do the 4 microservices communicate and stay synchronized?
**Interviewer:** "How do your independent Python scripts coordinate state without direct RPC/HTTP calls?"

**Situation:** Direct REST API calls between microservices create tight coupling, cascading failures, and complex retry logic.
**Task:** Establish an asynchronous, loosely coupled communication mesh.
**Action:** All communication occurs via Kafka pub/sub channels:
- `0_live_capture.py` -> `network-flows` topic.
- `2_consumer_features.py` reads `network-flows` -> outputs `feature-vectors` topic.
- `4_decision_engine.py` reads `feature-vectors` -> outputs `alerts` topic.
- `7_redis_consumer.py` reads `alerts` topic -> writes Redis key `recent_alerts`.
**Result:** Zero direct inter-process dependencies. Any component can be restarted independently without interrupting upstream producers.

## 10. What metrics would you track in production to monitor overall pipeline health?
**Interviewer:** "How would you set up Prometheus and Grafana monitoring for this system in production?"

**Situation:** Enterprise SOC deployments require continuous monitoring to ensure system health and SLA compliance.
**Task:** Define key performance indicators (KPIs) for pipeline health.
**Action:** I would track 4 core golden signals:
1. **Kafka Consumer Lag:** Unconsumed message count on `network-flows` and `feature-vectors` topics (indicates slow consumer bottleneck).
2. **Feature Extractor Active Bucket Count:** Number of active IP flow buckets in `WindowStore` memory.
3. **Inference Latency (p99):** Milliseconds taken by PyTorch `decision_engine.py` per feature vector.
4. **Packet Capture Loss Rate:** Percentage of packets dropped by Npcap/eBPF kernel ring buffer.
**Result:** Enables proactive auto-scaling of feature extraction and decision engine consumer replicas before performance degrades.

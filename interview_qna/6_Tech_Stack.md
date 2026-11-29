# Technology Stack & Tooling Q&A

## 1. Walk me through every technology in your tech stack and justify its selection.
**Interviewer:** "What technologies make up this project's stack, and why did you choose each one?"

**Situation:** The system requires low-level packet capture, streaming message transport, deep learning inference, state caching, and a user interface.
**Task:** Select a cohesive, high-performance technology stack.
**Action:** I selected the following technology stack:
- **Python 3.10+**: Core programming language. Industry standard for ML/DL and security automation.
- **Scapy & Npcap**: Low-level packet sniffing and frame parsing engine.
- **Apache Kafka & ZooKeeper**: High-throughput distributed message broker.
- **PyTorch**: Deep learning framework for multi-modal neural network models.
- **Redis**: In-memory data store for caching live alert states.
- **Streamlit & Altair**: Interactive web UI and declarative visualization library.
- **Docker & Docker Compose**: Containerization and orchestration for backend infrastructure services.
**Result:** Delivered a decoupled, maintainable, end-to-end real-time security system entirely within a unified ecosystem.

## 2. Why Scapy and Npcap over standard Python socket programming for live packet sniffing?
**Interviewer:** "Why use Scapy and Npcap instead of Python's built-in `socket` module?"

**Situation:** Standard Python `socket.socket(AF_INET, SOCK_RAW)` sockets operating on Windows do not capture incoming TCP SYN frames or lower-level Layer-2 Ethernet headers properly.
**Task:** Intercept full raw Ethernet and IP headers across Windows and Linux.
**Action:** I integrated Scapy backed by the **Npcap driver** (the modern Windows packet capture library replacing WinPcap). Npcap hooks directly into the Windows NDIS network driver stack.
**Result:** `0_live_capture.py` captures Layer-2 and Layer-3 headers (including TCP flags, IP options, packet lengths) reliably in real time.

*Code Reference (`src/0_live_capture.py`):*
```python
from scapy.all import sniff, IP, TCP, UDP

def packet_callback(pkt):
    if IP in pkt:
        payload = {
            "src_ip": pkt[IP].src,
            "dst_ip": pkt[IP].dst,
            "length": len(pkt),
            "proto":  pkt[IP].proto,
            "flags":  int(pkt[TCP].flags) if TCP in pkt else 0,
        }
```

## 3. Why confluent-kafka over kafka-python or AIOKafka?
**Interviewer:** "Why did you select `confluent-kafka` as your Python Kafka client?"

**Situation:** Pure-Python Kafka libraries (`kafka-python`) suffer from high CPU usage and garbage collection latency overhead when deserializing high-throughput packet streams.
**Task:** Maximize Kafka producer and consumer message throughput in Python.
**Action:** I chose `confluent-kafka` (which wraps librdkafka, the high-performance C/C++ Kafka library).
**Result:** Achieved 10x higher message throughput and lower memory consumption compared to pure-Python Kafka implementations.

## 4. Why PyTorch over TensorFlow or Keras for the deep learning engine?
**Interviewer:** "Why use PyTorch instead of TensorFlow/Keras for building your ThreatEncoder?"

**Situation:** Cyber threat detection architectures require dynamic multi-modal branching, custom loss calculations, and simple debugging.
**Task:** Select the optimal deep learning framework.
**Action:** I selected PyTorch because:
1. **Pythonic Object-Oriented Design:** `nn.Module` subclasses make modular multi-branch networks intuitive.
2. **Dynamic Computation Graph:** Eases runtime tensor debugging and shape inspection.
3. **Native TorchScript/C++ Export Support:** Allows exporting models for low-latency C++ inference if required.
**Result:** Simplified implementation of the complex `ThreatEncoder` + `ClassifierHead` + `AnomalyAutoencoder` multi-head architecture.

## 5. Why Redis for transient alert state caching?
**Interviewer:** "Why use Redis instead of Memcached or a local SQLite database for dashboard alerts?"

**Situation:** Streamlit web applications rerun top-to-bottom on every user click. Querying disk databases like SQLite introduces disk I/O lag, while Memcached lacks native data structures like capped Lists and Sorted Sets.
**Task:** Store recent alert histories and leaderboard rankings in memory with atomic operations.
**Action:** I used Redis data structures:
- **Lists (`LPUSH` / `LTRIM`):** Maintains a sliding buffer of the 500 most recent alerts.
- **Sorted Sets (`ZINCRBY`):** Maintains atomic real-time counts of top attacking IP addresses.
**Result:** Streamlit queries recent alerts in `< 2ms` with zero disk I/O overhead.

## 6. Why Streamlit for building the Security Operations Center (SOC) UI?
**Interviewer:** "Why choose Streamlit over traditional web frameworks like Django, Flask, or React?"

**Situation:** Building a dedicated React/Vue frontend requires dedicated UI developers, REST APIs, and state synchronization code.
**Task:** Build an interactive SOC analyst dashboard quickly within a pure Python environment.
**Action:** I used Streamlit (`6_dashboard.py`). Streamlit allows declaring UI components (metric cards, data tables, Altair charts, sidebar filters) directly inside Python code.
**Result:** Built a responsive SOC dashboard with real-time chart updates, severity filtering, and live metrics in under 400 lines of Python.

## 7. How does Docker & Docker Compose simplify the setup and deployment of ZooKeeper and Kafka?
**Interviewer:** "How does Docker Compose help manage your backend infrastructure?"

**Situation:** Installing Kafka and ZooKeeper manually on Windows requires installing Java JDK, configuring environment variables, editing `server.properties`, and managing multiple terminal processes.
**Task:** Provide a single-command reproducible infrastructure setup.
**Action:** I authored `docker-compose.yml` declaring ZooKeeper, Kafka, and Kafka UI services with health checks, volume mounts, and network port bindings.
**Result:** Running `docker compose up -d` spins up the entire streaming infrastructure in under 10 seconds on any host machine running Docker.

## 8. What Python virtual environment management strategy did you follow to avoid DLL and library path conflicts on Windows?
**Interviewer:** "How did you manage Python dependencies and virtual environments on Windows?"

**Situation:** Windows installations frequently experience C-extension DLL loading errors (e.g. `confluent_kafka` or PyTorch `torch` C++ bindings) when system Python paths collide with virtual environment paths.
**Task:** Enforce strict virtual environment isolation across terminal windows.
**Action:** Created a dedicated project virtual environment `.venv/` and configured execution commands to explicitly invoke the virtual environment Python interpreter:
```powershell
.venv\Scripts\python.exe src/2_consumer_features.py
.venv\Scripts\python.exe -m streamlit run src/6_dashboard.py
```
**Result:** Eliminated DLL load failures and path mismatch errors across all microservices.

## 9. How are Altair and Pandas used within the dashboard for real-time visualization?
**Interviewer:** "How do Pandas and Altair render real-time charts in `6_dashboard.py`?"

**Situation:** Raw JSON alert strings from Redis must be parsed, structured, and visually rendered into time-series graphs.
**Task:** Render live threat distribution and anomaly score charts.
**Action:** In `src/6_dashboard.py`:
1. JSON alert strings are converted into a Pandas DataFrame (`pd.DataFrame(alerts)`).
2. Timestamp strings are parsed into datetime objects.
3. Altair creates declarative charts (`alt.Chart(df).mark_line().encode(x='timestamp', y='anomaly_score', color='verdict')`).
**Result:** Provides interactive zooming, panning, and color-coded threat visualizations for SOC analysts.

## 10. How would you replace Scapy with eBPF (Extended Berkeley Packet Filter) for Linux kernel-level packet capture in a high-performance production build?
**Interviewer:** "How would you upgrade packet capture performance for 10Gbps+ enterprise network links?"

**Situation:** Scapy in Python operates in user-space, requiring every packet to be copied from the kernel network driver across user-space context switches, limiting throughput to ~100k packets/sec.
**Task:** Achieve kernel-level packet filtering at multi-gigabit speeds.
**Action:** I would replace Scapy with an **eBPF (Extended Berkeley Packet Filter)** program written in C (using CILIUM/ebpf or bcc):
1. Load eBPF bytecode directly into the Linux kernel socket filter (`XDP` - eXpress Data Path).
2. Extract flow features directly inside the kernel network driver hook.
3. Push extracted features to user-space Python using eBPF ring buffers (`bpf_ringbuf_output`).
**Result:** Bypasses kernel-to-user-space memory copies, increasing packet processing capacity to 10Gbps+ wire speed.

# What is Linux Doing in this Project? Q&A

## 1. How did you set up Kali Linux and Ubuntu Linux to simulate real-world attacks?
**Interviewer:** "Where does the attack data come from? Did you just replay a static CSV dataset?"

**Situation:** While the ML models were trained on offline datasets (CIC-IDS-2017), validating a real-time detection pipeline requires live packet generation across a actual network interfaces.
**Task:** Establish a controlled virtual network lab to generate live malicious traffic and capture it on the fly.
**Action:** I configured two Virtual Machines on a Host-Only virtual network:
- **Kali Linux (`192.168.56.102`)**: Acted as the attacker VM.
- **Ubuntu Linux (`192.168.56.101`)**: Acted as the target victim server running standard network services (HTTP, SSH).
On my host machine (Windows), `src/0_live_capture.py` listened on the VirtualBox Host-Only Network adapter (`\Device\NPF_{...}`).
**Result:** When I executed Nmap scans or HTTP stress tests from Kali against Ubuntu, raw packets crossed the virtual network interface, were captured live by Scapy, streamed through Kafka, and flagged on the SOC dashboard in real time.

## 2. Why use Kali Linux as the attacker platform instead of writing synthetic Python attack scripts?
**Interviewer:** "Why use Kali Linux specifically for this task?"

**Situation:** Synthetic packet generation scripts often generate unrealistically uniform packet headers that fail to capture real OS TCP/IP stack behavior (such as window sizes, TTL variations, and TCP options).
**Task:** Generate authentic, low-level network attack signatures.
**Action:** I used Kali Linux because it is the industry-standard penetration testing distribution. It includes production-grade offensive security tools like `nmap` (stealth SYN scans), `hping3` (volumetric flood attacks), and `hydra` (brute-force attacks).
**Result:** Running authentic security tools from Kali ensured that the packet headers captured by `0_live_capture.py` accurately reflected real adversary techniques, validating the system's real-world detection capability.

## 3. What specific Nmap scan flags did you run from Kali, and how do they manifest in packet headers?
**Interviewer:** "What exact Nmap command did you run from Kali, and what packets did it generate?"

**Situation:** I needed to test whether the pipeline could detect stealthy port scans without establishing full TCP connections.
**Task:** Execute a TCP SYN Stealth Scan from Kali Linux against the Ubuntu target.
**Action:** In Kali Linux, I ran:
```bash
nmap -sS -p 1-10000 192.168.56.101
```
**Result:** The `-sS` flag sends raw TCP SYN packets to ports 1 through 10,000 without sending ACK responses. `0_live_capture.py` logged a sudden spike in packets with `TCP_FLAGS = 0x02` (SYN only) coming from a single source IP with zero completed 3-way handshakes, causing the Feature Extractor to compute a high `syn_flag_count` and triggering a `PORTSCAN` verdict in the Decision Engine.

## 4. How does the host packet sniffer capture traffic between two virtual machines?
**Interviewer:** "How can a Windows host script capture packets sent between Kali Linux and Ubuntu Linux inside a hypervisor?"

**Situation:** Virtual machine traffic normally stays contained within the hypervisor's virtual switch.
**Task:** Intercept VM-to-VM network frames on the host operating system.
**Action:** I attached both VMs to a VirtualBox **Host-Only Network Adapter**. This creates a virtual network interface on the host OS. I ran `0_live_capture.py` with Scapy using promiscuous mode on the Npcap driver bound to that host-only adapter index.
**Result:** The host Npcap driver intercepts every ethernet frame traversing the virtual switch interface, allowing Python to mirror and capture all traffic passing between Kali and Ubuntu.

*Code Reference (`src/0_live_capture.py`):*
```python
# Binding Scapy sniffer to VirtualBox Host-Only adapter interface
sniff(iface=args.interface, prn=packet_callback, store=0)
```

## 5. How does Docker Desktop use WSL2 (Linux Subsystem) to run Kafka and ZooKeeper?
**Interviewer:** "How do Docker containers run Linux services on a Windows machine?"

**Situation:** Apache Kafka and ZooKeeper require a POSIX-compliant environment for optimal disk I/O and process signal management, which Windows native CMD/PowerShell lacks.
**Task:** Run Kafka and ZooKeeper inside isolated Linux environments on a Windows desktop.
**Action:** I utilized Docker Desktop backed by **WSL2 (Windows Subsystem for Linux 2)**. WSL2 runs a real Linux kernel (lightweight VM) on top of Hyper-V. The `docker-compose.yml` file spins up Linux containers for ZooKeeper, Kafka, and Kafka UI.
**Result:** Kafka runs in its native Linux environment inside WSL2 with high file I/O performance, while host Python scripts communicate with it seamlessly via forwarded localhost ports (`localhost:9092`).

*Code Reference (`docker-compose.yml`):*
```yaml
services:
  kafka:
    image: confluentinc/cp-kafka:7.5.0
    ports:
      - "9092:9092"
    environment:
      KAFKA_ADVERTISED_LISTENERS: PLAINTEXT://localhost:9092
```

## 6. How would you inspect Linux network interface statistics during an attack using Linux CLI tools?
**Interviewer:** "If you were logged into the Ubuntu target machine during an attack, what Linux commands would you use to inspect the incoming attack traffic?"

**Situation:** A security engineer needs to verify network traffic directly on the Linux target host during an active incident.
**Task:** Troubleshoot and inspect incoming packet rates using standard Linux CLI utilities.
**Action:** I would execute the following commands on the Ubuntu Linux server:
1. `ip -s link show eth0`: Check for dropped packets, errors, and interface RX/TX byte counts.
2. `sudo tcpdump -i eth0 -n "tcp[tcpflags] & (tcp-syn) != 0"`: Filter live incoming TCP SYN packets to identify port scan sources.
3. `ss -tupa`: Inspect active socket connections and check for socket buffer backlog exhaustion during SYN floods.
**Result:** Validates host network health and confirms traffic patterns observed on the detection dashboard.

## 7. How does the system handle TCP SYN floods vs UDP floods originating from Linux?
**Interviewer:** "How does your pipeline differentiate between a TCP SYN flood and a UDP flood initiated from Kali?"

**Situation:** TCP and UDP floods exhibit structurally different packet headers and protocol behaviors.
**Task:** Extract protocol-agnostic and protocol-specific features to differentiate flood types.
**Action:** In `src/utils/feature_store.py`, `WindowStore` parses protocol numbers (`IPPROTO_TCP` vs `IPPROTO_UDP`). For TCP traffic, it tracks flag ratios (`syn_count`, `ack_count`, `rst_count`). For UDP traffic, flag ratios are zero, but packet rate (`pkts_per_sec`) and payload size variance are measured.
**Result:** A TCP SYN flood yields high `syn_count` and low `ack_count`, while a UDP flood yields high `udp_pkt_count` with zero flags, enabling the ML classifier to distinguish `DOS_SYN` from `DOS_UDP`.

## 8. Why is Linux preferred over Windows for deploying security microservices in production?
**Interviewer:** "Why would you deploy this entire pipeline on Linux servers in production instead of Windows?"

**Situation:** Enterprise network traffic requires high throughput, minimal OS overhead, and scriptable daemon management.
**Task:** Evaluate OS suitability for production security infrastructure.
**Action:** I selected Linux as the target production deployment OS because:
1. **Kernel Packet Capture:** Linux supports `eBPF` and `AF_PACKET` raw sockets, which bypass user-space context switches for multi-gigabit packet processing.
2. **Resource Efficiency:** Headless Linux distributions consume significantly less RAM and CPU than Windows Server.
3. **Containerization Native:** Docker containers run natively on the Linux kernel without virtualized hypervisor layers like WSL2.
**Result:** Achieves higher packet capture throughput and lower latency under heavy traffic loads.

## 9. How did you configure Docker Compose networking between Linux containers and Windows host processes?
**Interviewer:** "How do host Python scripts connect to Kafka running inside a Linux Docker container?"

**Situation:** Docker container networking can isolate container IPs from host localhost interfaces, causing connection timeouts when host Python scripts try to reach Kafka on `localhost:9092`.
**Task:** Expose Linux container ports correctly to the host network interface.
**Action:** In `docker-compose.yml`, I configured dual Kafka listeners:
```yaml
KAFKA_LISTENERS: PLAINTEXT://0.0.0.0:29092,PLAINTEXT_HOST://0.0.0.0:9092
KAFKA_ADVERTISED_LISTENERS: PLAINTEXT://kafka:29092,PLAINTEXT_HOST://localhost:9092
KAFKA_LISTENER_SECURITY_PROTOCOL_MAP: PLAINTEXT:PLAINTEXT,PLAINTEXT_HOST:PLAINTEXT
```
**Result:** Inter-container communication (e.g., Kafka UI to Kafka) uses `kafka:29092`, while host-level Python scripts connect directly via `localhost:9092`.

## 10. How would you automate attack simulation in a CI/CD pipeline using headless Linux containers?
**Interviewer:** "How would you automatically test this pipeline in a GitHub Actions or GitLab CI pipeline?"

**Situation:** Manual VM-based testing with Kali Linux is slow and cannot run inside automated CI/CD build environments.
**Task:** Automate end-to-end integration testing of the threat detection pipeline.
**Action:** I would replace the VirtualBox Kali VM with lightweight headless Linux Docker containers running containerized attack tools (e.g., `instrumentisto/nmap` container). In CI/CD:
1. Spin up Kafka and pipeline microservices via `docker compose up -d`.
2. Execute a containerized Nmap container targeting a dummy service container.
3. Assert that an alert message with verdict `PORTSCAN` appears on the `alerts` Kafka topic within 60 seconds.
**Result:** Provides automated continuous integration testing for threat detection accuracy on every git push.

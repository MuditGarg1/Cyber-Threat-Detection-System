# Dataset Instructions

## Where to Get Your Dataset

This pipeline supports two datasets. Download one and place the CSV file(s) in this `data/` directory.

---

## Option 1: CICIDS2017 (Recommended)

**URL:** https://www.unb.ca/cic/datasets/ids-2017.html

**What it contains:**
- 78 network flow features extracted by CICFlowMeter
- ~2.8 million records across 8 CSV files (one per day of capture)
- Classes: BENIGN, DoS GoldenEye, DoS Hulk, DoS Slowhttptest, DoS slowloris, FTP-Patator, Heartbleed, Infiltration, PortScan, SSH-Patator, Web Attack – Brute Force, Web Attack – SQL Injection, Web Attack – XSS, Bot, DDoS

**Download steps:**
1. Go to the URL above → click "Download" → register with your institutional email
2. Download `GeneratedLabelledFlows.zip` (~300 MB)
3. Extract and place one or more CSVs here, e.g.:
   ```
   data/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv
   data/Monday-WorkingHours.pcap_ISCX.csv
   ```
4. For a quick test, start with just `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` (~80 MB, has DDoS + BENIGN)

**Quick start command:**
```bash
python src/1_producer.py --file data/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv --delay 0.01
```

---

## Option 2: NSL-KDD

**URL:** https://www.unb.ca/cic/datasets/nsl.html

**What it contains:**
- 41 features (connection-level statistics, no raw IPs)
- Classes: normal, neptune, warezclient, ipsweep, portsweep, teardrop, nmap, satan, smurf, pod, back, guess_passwd, ftp_write, multihop, rootkit, buffer_overflow, imap, warezmaster, phf, land, loadmodule, spy, perl, r2l, u2r, dos, probe
- Two files: `KDDTrain+.txt` (training) and `KDDTest+.txt` (testing)

**Download steps:**
1. Go to the URL above → download `NSL-KDD.zip`
2. Extract and place here:
   ```
   data/KDDTrain+.txt
   data/KDDTest+.txt
   ```

**Quick start command:**
```bash
python src/1_producer.py --file data/KDDTrain+.txt --dataset nslkdd --delay 0.01
```

---

## Generating a Small Synthetic Sample (No Download Required)

If you just want to test the pipeline end-to-end without downloading a real dataset, run the sample generator:

```bash
python data/generate_sample.py
```

This creates `data/sample_features.csv` with 5,000 synthetic feature vectors — useful for verifying the training and evaluation scripts work before using real data.

---

## Column Mapping Reference

### CICIDS2017 → Internal schema
| Internal field | CICIDS2017 column |
|---|---|
| src_ip | Source IP |
| dst_ip | Destination IP |
| dst_port | Destination Port |
| protocol | Protocol (6=TCP, 17=UDP, 1=ICMP) |
| packets | Total Fwd Packets |
| bytes_sent | Total Length of Fwd Packets |
| bytes_recv | Total Length of Bwd Packets |
| label | Label |

### NSL-KDD → Internal schema
| Internal field | NSL-KDD column |
|---|---|
| protocol | protocol_type |
| packets | count |
| bytes_sent | src_bytes |
| bytes_recv | dst_bytes |
| auth_success | logged_in |
| label | label |

> **Note:** NSL-KDD does not include real IP addresses. The producer synthesises fake IPs (192.168.x.x) from the row index for windowing purposes.

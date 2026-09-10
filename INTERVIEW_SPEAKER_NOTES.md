# Interview Speaker Notes — Concise Answers (rehearse these)

Explain the pipeline end-to-end
- One-liner: "Capture events → Kafka → WindowStore aggregates into fixed-size feature vectors → model (encoder+classifier + anomaly head) → alerts." Use this to frame any deep dive.
- Expand (15–30s): mention scapy/producer, Kafka topics, WindowStore feature groups, `ThreatEncoder` fusion, classifier for known attacks and anomaly head for unknowns.

Why hybrid classifier + anomaly detector?
- One-liner: "Classifier labels known attacks; anomaly head flags novel behaviour — together they reduce missed detections while giving actionable labels." 
- Tip: give a concrete example (classifier detects 'PortScan'; anomaly flags a novel multi-host pattern).

How do you handle class imbalance?
- One-liner: "Stratified splits, label smoothing, class weights or targeted oversampling for rare classes; monitor per-class PR curves." 
- Tip: mention per-class thresholds and business-driven operating points.

Why train autoencoder on fused embeddings instead of raw features?
- One-liner: "Fused embeddings are lower-dim, semantically richer and reduce autoencoder capacity/overfitting; modality encoders remove noise." 
- Tip: note alternative (train on raw features) but emphasise scaling and noise trade-offs.

How do you detect drift and when to retrain?
- One-liner: "Monitor feature distributions, score distribution drift, and alert rates; trigger retrain when statistical drift or operational KPIs degrade." 
- Tip: cite KS test, PSI, and replayable Kafka for retraining on recent history.

How to set anomaly thresholds?
- One-liner: "Calibrate on validation mixtures of benign+attacks and choose threshold by desired false-positive rate or F1 optimization." 
- Tip: emphasise business constraint (analyst capacity) when choosing threshold.

Why not RNN/Transformer for sequences?
- One-liner: "They are more expressive but need more data and padding/masking logic; aggregated windows simplify engineering and explanation." 
- Tip: propose this as a plausible extension when asked about improvements.

How to scale and reduce inference latency?
- One-liner: "Partition Kafka + scale consumers; batch inference; convert models to TorchScript/ONNX; use GPUs or quantization." 
- Tip: mention model sharding and autoscaling based on input throughput.

How to secure Kafka and the pipeline?
- One-liner: "Use TLS and SASL, network ACLs, secure storage for secrets, and limit raw data retention; audit model and data changes." 
- Tip: call out replacing plaintext configs with a vault in production.

What metrics to present to SOC managers?
- One-liner: "Alert precision, true-positive rate for high-severity attacks, time-to-detect, and analyst workload (alerts/hour)." 
- Tip: tie metrics to business impact (reduce MTTD/MTTR and false-positive load).

How to debug model performance drop?
- One-liner: "Check input feature distribution drift, label leakage, mismatched scaler/encoder versions, and run ablation tests on features." 
- Tip: keep a reproducible training snapshot and quick retrain pipeline.

Extensions and quick talking points
- Cross-modal attention: improves interaction learning — mention as next-step research idea.
- VAE instead of AE: gives probabilistic scores aiding thresholding.
- Graph analytics: detect distributed campaigns spanning IPs.

Rehearsal tips
- Keep answers short (1–2 sentences), then offer to dive into code (point to `src/3_train_model.py` and `src/utils/model_arch.py`).
- Use one concrete example per concept to make answers vivid.

Saved to: [INTERVIEW_SPEAKER_NOTES.md](INTERVIEW_SPEAKER_NOTES.md)

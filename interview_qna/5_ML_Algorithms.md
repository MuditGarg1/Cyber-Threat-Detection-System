# Machine Learning & Deep Learning Algorithms Q&A

## 1. Can you explain the neural network architecture of the ThreatEncoder and its multi-head outputs?
**Interviewer:** "Walk me through the exact deep learning architecture used in `4_decision_engine.py`."

**Situation:** Cyber threat detection requires classifying known attack types while simultaneously flagging unknown zero-day anomalies.
**Task:** Design a multi-task neural network capable of supervised classification and unsupervised anomaly detection.
**Action:** I built a custom PyTorch architecture in `src/utils/model_arch.py`:
1. **ThreatEncoder:** Takes 34 input features, splits them into 4 domain sub-networks (`N_NET=10`, `N_HTTP=8`, `N_AUTH=8`, `N_TIME=8`), passes each through Linear -> ReLU -> BatchNorm layers, and fuses them into a 128-dimensional dense embedding space.
2. **ClassifierHead (Supervised):** A 2-layer MLP (`Linear(128, 64) -> ReLU -> Dropout(0.2) -> Linear(64, n_classes)`) trained with CrossEntropyLoss to classify known threats (DDoS, PortScan, Benign).
3. **AnomalyAutoencoder (Unsupervised):** An autoencoder (`Linear(128, 64) -> ReLU -> Linear(64, 128)`) trained *only* on BENIGN traffic to reconstruct the 128-dim embedding space.
**Result:** Outputs a discrete classification verdict AND a continuous anomaly score for every feature vector.

*Code Reference (`src/utils/model_arch.py`):*
```python
class ClassifierHead(nn.Module):
    def __init__(self, n_classes: int, input_dim: int = OUTPUT_DIM):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(input_dim, 64),
            nn.ReLU(),
            nn.Dropout(0.2),
            nn.Linear(64, n_classes),
        )

class AnomalyAutoencoder(nn.Module):
    def __init__(self, input_dim: int = OUTPUT_DIM, bottleneck_dim: int = 64):
        super().__init__()
        self.encoder = nn.Sequential(nn.Linear(input_dim, bottleneck_dim), nn.ReLU())
        self.decoder = nn.Sequential(nn.Linear(bottleneck_dim, input_dim))
```

## 2. How did you handle extreme class imbalance in the training dataset?
**Interviewer:** "Network security datasets are 95%+ benign. How did you prevent the classifier from biasing towards benign?"

**Situation:** Training a naive CrossEntropy loss model on heavily imbalanced datasets causes the network to collapse into predicting the majority class ("BENIGN") for high overall accuracy while completely missing rare attack classes.
**Task:** Ensure high recall and precision on rare attack classes.
**Action:** In `src/3_train_model.py`:
1. Applied **Label Smoothing** (`label_smoothing=0.1`) in `nn.CrossEntropyLoss`. This prevents the model from assigning 1.0 probability targets to majority classes, reducing overconfidence.
2. Used `stratify=y` in `train_test_split` to maintain exact class proportions across train and validation splits.
3. Added weight decay (`1e-4`) in Adam optimizer to regularize weights.
**Result:** Improved minority class detection (e.g. Brute Force SSH attacks) without sacrificing benign classification precision.

## 3. Why did you train the Anomaly Autoencoder exclusively on BENIGN traffic?
**Interviewer:** "Why train the Autoencoder on benign traffic only instead of all traffic?"

**Situation:** An Autoencoder learns to compress and reconstruct whatever feature distribution it is trained on.
**Task:** Create an effective zero-day anomaly detector.
**Action:** I filtered the dataset to train `AnomalyAutoencoder` strictly on rows where `label == BENIGN`. The Autoencoder learns to reconstruct normal traffic embeddings with near-zero Mean Squared Error (MSE).
**Result:** When malicious or zero-day traffic passes through the Autoencoder, the model cannot reconstruct the unfamiliar feature combinations, producing a high reconstruction MSE loss (`> threshold`), flagging the vector as an anomaly.

*Code Reference (`src/3_train_model.py`):*
```python
# Compute fused embeddings for BENIGN samples only
T = lambda a: torch.from_numpy(a[benign_mask]).float().to(device)
with torch.no_grad():
    fused_benign = encoder(T(X_net), T(X_http), T(X_auth), T(X_time)).cpu()

# Train autoencoder on benign embeddings
for epoch in range(1, epochs + 1):
    x_hat = autoencoder(x_batch)
    loss  = criterion(x_hat, x_batch)  # MSE Loss
```

## 4. How is the Anomaly Score calculated during live inference in the Decision Engine?
**Interviewer:** "Walk me through the math used to compute the anomaly score in `4_decision_engine.py`."

**Situation:** The Decision Engine needs a quantitative numerical metric indicating how abnormal an incoming feature vector is.
**Task:** Compute a scalar anomaly score from PyTorch tensor outputs.
**Action:** In `4_decision_engine.py`, given the fused embedding tensor $\mathbf{z} \in \mathbb{R}^{128}$ from `ThreatEncoder`:
1. Pass $\mathbf{z}$ through `AnomalyAutoencoder` to obtain reconstructed embedding $\hat{\mathbf{z}} = \text{Autoencoder}(\mathbf{z})$.
2. Compute the element-wise Mean Squared Error:
$$\text{MSE} = \frac{1}{D} \sum_{i=1}^{D} (z_i - \hat{z}_i)^2$$
3. Compare $\text{MSE}$ against a tuned threshold $\tau = 0.05$.
**Result:** Returns a continuous float `anomaly_score`. If $\text{MSE} > \tau$, `is_anomaly` is set to `True` in the emitted alert payload.

*Code Reference (`src/4_decision_engine.py`):*
```python
with torch.no_grad():
    fused = encoder(x_net, x_http, x_auth, x_time)
    logits = classifier(fused)
    recon = autoencoder(fused)
    
    # Calculate MSE reconstruction loss
    mse_loss = torch.mean((recon - fused) ** 2, dim=1).item()
    is_anomaly = mse_loss > ANOMALY_THRESHOLD
```

## 5. What is the role of `StandardScaler` and `LabelEncoder` saved during training, and why are they loaded during live inference?
**Interviewer:** "Why are `scaler.joblib` and `label_encoder.joblib` required by the Decision Engine?"

**Situation:** Feature raw values span vastly different numerical ranges (e.g. flow duration in microseconds vs TCP flag count 0/1).
**Task:** Prevent large numeric ranges from dominating gradient updates and ensure identical live inference scaling.
**Action:** During training (`3_train_model.py`), `StandardScaler` fits mean $\mu$ and standard deviation $\sigma$ across all feature columns and saves the object to `models/scaler.joblib`. `LabelEncoder` maps string labels (`BENIGN`, `DOS_SYN`) to integers (`0, 1`) and saves to `models/label_encoder.joblib`.
**Result:** `4_decision_engine.py` loads `scaler.joblib` at startup and executes `scaler.transform(live_raw_features)` before tensor conversion, guaranteeing that live data is transformed using the exact scaling parameters used during model training.

## 6. How does the PyTorch model handle missing or null values in real-time feature streams?
**Interviewer:** "What happens if a feature vector emitted by the Feature Extractor contains `NaN` or missing values?"

**Situation:** Missing network packets or unparseable HTTP headers can result in `NaN` or `None` values in feature dictionaries, which crash PyTorch matrix multiplication.
**Task:** Ensure robust feature preprocessing before PyTorch tensor conversion.
**Action:** In `src/4_decision_engine.py`, incoming feature dictionaries are converted to Pandas DataFrames/NumPy arrays and preprocessed with `.fillna(0.0)`.
**Result:** `NaN` values are safely imputed as `0.0` prior to `StandardScaler.transform()`, preventing PyTorch NaN gradient propagation errors.

## 7. Why include Isolation Forest as an alternative anomaly detector option in `3_train_model.py`?
**Interviewer:** "Why did you implement `IsolationForestDetector` as an option alongside `AnomalyAutoencoder`?"

**Situation:** Deep learning autoencoders require sufficient training data and GPU/CPU compute overhead. Small deployments may prefer lighter, non-neural anomaly detection algorithms.
**Task:** Provide a lightweight, non-deep-learning anomaly detection option.
**Action:** In `src/utils/model_arch.py` and `src/3_train_model.py`, I implemented `IsolationForestDetector` using scikit-learn's `IsolationForest`. Passing `--use-isolation-forest` fits an ensemble of 200 isolation trees on benign fused embeddings.
**Result:** Provides an alternative anomaly detector that trains faster on small datasets and offers deterministic decision boundary tree splits.

## 8. How do you evaluate classifier performance in `5_evaluation.py`?
**Interviewer:** "What metrics do you use to evaluate your threat classification model?"

**Situation:** Accuracy alone is misleading in cybersecurity due to class imbalance.
**Task:** Comprehensive multi-class model performance evaluation.
**Action:** In `src/5_evaluation.py`, I generate:
1. **Confusion Matrix:** Evaluates true positives, false positives, true negatives, and false negatives per class.
2. **Classification Report:** Precision, Recall, and F1-Score per threat class.
3. **Macro/Weighted F1-Score:** Measures overall performance across rare and common threat types.
**Result:** Validates that key attack categories (e.g. `PORTSCAN`, `DDOS`) achieve `> 95%` F1-score before pushing model artifacts to `models/`.

## 9. What gradient clipping and learning rate scheduling techniques did you use to stabilize training?
**Interviewer:** "How did you prevent exploding gradients and training divergence during PyTorch training?"

**Situation:** Deep neural networks with batch normalization can experience exploding gradients when training on heterogeneous tabular features.
**Task:** Stabilize PyTorch optimization across epochs.
**Action:** In `3_train_model.py`:
1. Applied **Gradient Clipping**: `torch.nn.utils.clip_grad_norm_(params, max_norm=5.0)` to cap gradient norms.
2. Applied **Learning Rate Scheduler**: `torch.optim.lr_scheduler.ReduceLROnPlateau(optimizer, mode='min', factor=0.5, patience=3)` to halve the learning rate when validation loss plateaus.
3. Applied **Early Stopping**: Stopped training if validation loss failed to improve for 7 consecutive epochs.
**Result:** Smooth convergence to minimal loss without gradient explosion or overfitting.

## 10. How would you implement Online / Incremental Learning to update model weights on new live traffic without full retraining?
**Interviewer:** "How would you update the PyTorch model in real time as new threat patterns emerge?"

**Situation:** Retraining the model from scratch on gigabytes of historical CSV data for every new threat signature is computationally expensive.
**Task:** Implement online incremental model updating.
**Action:** I would implement a fine-tuning pipeline:
1. Collect verified false positive / false negative feature vectors into a replay buffer.
2. Freeze the lower layers of `ThreatEncoder` to preserve generalized feature extraction.
3. Perform low-learning-rate fine-tuning (`lr=1e-5`) on `ClassifierHead` for 2–3 epochs using the replay buffer.
4. Validate on a benchmark test set before swapping model weights dynamically in memory.
**Result:** Enables rapid adaptation to emerging attack techniques with minimal training compute overhead.

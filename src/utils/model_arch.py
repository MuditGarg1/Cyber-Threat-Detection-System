"""
src/utils/model_arch.py
========================
All PyTorch model classes for the threat detection pipeline.

Architecture overview
---------------------

    HTTP features  (N_HTTP)   ─► HTTPEncoder  ─► http_emb  (64-d)  ┐
    Network feats  (N_NET)    ─► NetEncoder   ─► net_emb   (64-d)  ├─► FusionMLP ─► fused_emb (64-d)
    Auth features  (N_AUTH)   ─► AuthEncoder  ─► auth_emb  (64-d)  ┤              ┌─► ClassifierHead (n_classes)
    Temporal feats (N_TIME)   ─► TimeEncoder  ─► time_emb  (32-d)  ┘              └─► AnomalyAutoencoder

Each encoder is a tiny 2-layer MLP — deliberately simple so every layer
can be explained in a report or presentation.

The FusionMLP concatenates all four embeddings and learns a joint
representation.  A commented-out cross-modal attention alternative is
included if you want to demonstrate attention mechanisms.

For anomaly detection two alternatives are provided:
  1. AnomalyAutoencoder (default) — trained only on benign traffic,
     uses reconstruction error as the anomaly score.
  2. IsolationForestDetector — a scikit-learn wrapper with the same
     interface.  Swap it in by setting USE_ISOLATION_FOREST = True
     in 3_train_model.py.
"""

from __future__ import annotations

import torch
import torch.nn as nn
import torch.nn.functional as F


# =============================================================================
# Feature dimension constants
# Keep these in sync with the feature names in feature_store.py
# =============================================================================

# Network features: 16 values (see WindowBucket.compute_features)
N_NET: int = 16
# HTTP features: 6 values
N_HTTP: int = 6
# Auth features: 4 values
N_AUTH: int = 4
# Temporal features: 5 values
N_TIME: int = 5

# Embedding sizes for each modality
EMB_NET: int = 64
EMB_HTTP: int = 64
EMB_AUTH: int = 64
EMB_TIME: int = 32

# Combined embedding after fusion
FUSED_DIM: int = EMB_NET + EMB_HTTP + EMB_AUTH + EMB_TIME  # = 224
HIDDEN_DIM: int = 128
OUTPUT_DIM: int = 64   # Final fused representation fed to both heads


# =============================================================================
# Per-modality Encoders
# =============================================================================

class ModalityEncoder(nn.Module):
    """
    Generic 2-layer feedforward encoder for one feature modality.

    Layer structure:
        Input (in_dim) → Linear → BatchNorm → ReLU → Dropout
                       → Linear → BatchNorm → ReLU
                       → Output (out_dim)

    BatchNorm stabilises training when feature scales differ wildly
    (e.g. bytes_sent can be millions while ratios are 0-1).
    Dropout (p=0.2) provides mild regularisation.

    PRODUCTION NOTE:
        A transformer encoder over the raw time-series would be more
        powerful, but requires padding/masking logic.  This MLP is
        sufficient for aggregated window features.
    """

    def __init__(self, in_dim: int, out_dim: int, hidden_dim: int | None = None):
        super().__init__()
        hidden_dim = hidden_dim or max(in_dim * 2, out_dim)

        self.encoder = nn.Sequential(
            # Layer 1: project input to hidden space
            nn.Linear(in_dim, hidden_dim),
            nn.BatchNorm1d(hidden_dim),
            nn.ReLU(),
            nn.Dropout(p=0.2),

            # Layer 2: project to output embedding space
            nn.Linear(hidden_dim, out_dim),
            nn.BatchNorm1d(out_dim),
            nn.ReLU(),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.encoder(x)


# Named encoder classes so each one has a meaningful name in the model summary
class NetEncoder(ModalityEncoder):
    """Encodes network-flow features (packet counts, rates, port diversity)."""
    def __init__(self):
        super().__init__(in_dim=N_NET, out_dim=EMB_NET, hidden_dim=64)


class HTTPEncoder(ModalityEncoder):
    """Encodes HTTP-layer features (request rate, error codes, URL diversity)."""
    def __init__(self):
        super().__init__(in_dim=N_HTTP, out_dim=EMB_HTTP, hidden_dim=32)


class AuthEncoder(ModalityEncoder):
    """Encodes authentication features (failure rate, attempt frequency)."""
    def __init__(self):
        super().__init__(in_dim=N_AUTH, out_dim=EMB_AUTH, hidden_dim=32)


class TimeEncoder(ModalityEncoder):
    """
    Encodes temporal context (time-of-day cycles, window density).
    Smaller output (32-d) because temporal signals are lower-dimensional
    than network or HTTP signals.
    """
    def __init__(self):
        super().__init__(in_dim=N_TIME, out_dim=EMB_TIME, hidden_dim=16)


# =============================================================================
# Fusion MLP
# =============================================================================

class FusionMLP(nn.Module):
    """
    Fuses four modality embeddings into a single representation.

    Input:  concatenation of [net_emb, http_emb, auth_emb, time_emb] = 224-d
    Output: fused_emb = 64-d

    Layer structure:
        224 → 128 → ReLU → Dropout → 64 → ReLU

    ALTERNATIVE — Cross-Modal Attention (commented out below):
        Instead of simple concatenation + MLP, you could use a multi-head
        attention layer where each modality embedding attends to the others.
        This would let the model learn "how much should HTTP patterns inform
        the interpretation of auth patterns?" dynamically.
        Uncomment the CrossModalAttentionFusion class below to use it.
    """

    def __init__(self):
        super().__init__()
        self.fusion = nn.Sequential(
            nn.Linear(FUSED_DIM, HIDDEN_DIM),
            nn.BatchNorm1d(HIDDEN_DIM),
            nn.ReLU(),
            nn.Dropout(p=0.3),
            nn.Linear(HIDDEN_DIM, OUTPUT_DIM),
            nn.ReLU(),
        )

    def forward(
        self,
        net_emb: torch.Tensor,
        http_emb: torch.Tensor,
        auth_emb: torch.Tensor,
        time_emb: torch.Tensor,
    ) -> torch.Tensor:
        # Concatenate along feature axis (batch × 224)
        combined = torch.cat([net_emb, http_emb, auth_emb, time_emb], dim=1)
        return self.fusion(combined)


# ── Cross-modal attention alternative (swap in for FusionMLP if desired) ─────
# class CrossModalAttentionFusion(nn.Module):
#     """
#     Multi-head self-attention over the four modality embeddings.
#     Each modality embedding is treated as one "token" in a sequence of 4.
#     The attention mechanism learns how to weight each modality relative
#     to the others for the current input sample.
#     """
#     def __init__(self, embed_dim: int = 64, num_heads: int = 4):
#         super().__init__()
#         # Project all embeddings to the same dimension first
#         self.proj_net  = nn.Linear(EMB_NET,  embed_dim)
#         self.proj_http = nn.Linear(EMB_HTTP, embed_dim)
#         self.proj_auth = nn.Linear(EMB_AUTH, embed_dim)
#         self.proj_time = nn.Linear(EMB_TIME, embed_dim)
#         self.attn = nn.MultiheadAttention(embed_dim, num_heads, batch_first=True)
#         self.out_proj = nn.Linear(embed_dim * 4, OUTPUT_DIM)
#
#     def forward(self, net_emb, http_emb, auth_emb, time_emb):
#         # Stack into sequence: (batch, 4, embed_dim)
#         tokens = torch.stack([
#             self.proj_net(net_emb), self.proj_http(http_emb),
#             self.proj_auth(auth_emb), self.proj_time(time_emb)
#         ], dim=1)
#         attended, _ = self.attn(tokens, tokens, tokens)
#         flat = attended.reshape(attended.size(0), -1)  # (batch, 4*embed_dim)
#         return self.out_proj(flat)


# =============================================================================
# Full Encoder-Fusion model (encoders + fusion in one nn.Module)
# =============================================================================

class ThreatEncoder(nn.Module):
    """
    Encodes all four feature groups and fuses them into one vector.

    This is the shared backbone used by both the classifier head and
    the anomaly autoencoder head.
    """

    def __init__(self):
        super().__init__()
        self.net_encoder  = NetEncoder()
        self.http_encoder = HTTPEncoder()
        self.auth_encoder = AuthEncoder()
        self.time_encoder = TimeEncoder()
        self.fusion       = FusionMLP()

    def forward(
        self,
        net_feat: torch.Tensor,
        http_feat: torch.Tensor,
        auth_feat: torch.Tensor,
        time_feat: torch.Tensor,
    ) -> torch.Tensor:
        """
        Parameters
        ----------
        net_feat  : (batch, N_NET)   network flow features
        http_feat : (batch, N_HTTP)  HTTP request features
        auth_feat : (batch, N_AUTH)  authentication features
        time_feat : (batch, N_TIME)  temporal features

        Returns
        -------
        fused_emb : (batch, OUTPUT_DIM=64)  joint representation
        """
        net_emb  = self.net_encoder(net_feat)
        http_emb = self.http_encoder(http_feat)
        auth_emb = self.auth_encoder(auth_feat)
        time_emb = self.time_encoder(time_feat)
        return self.fusion(net_emb, http_emb, auth_emb, time_emb)


# =============================================================================
# Classifier Head
# =============================================================================

class ClassifierHead(nn.Module):
    """
    Multi-class softmax classifier over the fused embedding.

    Maps the 64-d fused representation to a probability distribution
    over all known attack classes (including BENIGN).

    Layer structure:
        64 → 32 → ReLU → Dropout → n_classes → Softmax

    Training objective: Cross-Entropy loss (label smoothing=0.1 for
    better generalisation on imbalanced classes).

    PRODUCTION NOTE:
        Threshold calibration (Platt scaling or temperature scaling) would
        be applied post-training to convert raw softmax scores to reliable
        probability estimates.
    """

    def __init__(self, n_classes: int):
        super().__init__()
        self.n_classes = n_classes
        self.head = nn.Sequential(
            nn.Linear(OUTPUT_DIM, 32),
            nn.ReLU(),
            nn.Dropout(p=0.2),
            nn.Linear(32, n_classes),
        )
        # Softmax along class dimension (dim=1) for multi-class output
        # NOTE: nn.CrossEntropyLoss expects raw logits, not softmaxed values.
        #       We only apply softmax at inference time.

    def forward(self, fused_emb: torch.Tensor) -> torch.Tensor:
        """Returns raw logits (use .softmax(dim=1) for probabilities)."""
        return self.head(fused_emb)

    def predict_proba(self, fused_emb: torch.Tensor) -> torch.Tensor:
        """Returns class probability distribution (sums to 1)."""
        return F.softmax(self.forward(fused_emb), dim=1)


# =============================================================================
# Anomaly Detection — Option 1: Autoencoder
# =============================================================================

class AnomalyAutoencoder(nn.Module):
    """
    Autoencoder trained ONLY on benign traffic samples.

    Architecture:
        Encoder:  64 → 32 → 16  (bottleneck)
        Decoder:  16 → 32 → 64  (reconstruction)

    The anomaly score for an input x is:
        score = MSE(x, decoder(encoder(x)))

    Benign traffic is reconstructed well (low score).
    Attack traffic is reconstructed poorly (high score) because the
    encoder has never seen it, so the bottleneck representation
    doesn't capture its patterns.

    This is why the autoencoder can detect UNKNOWN attack types that
    the classifier has never been trained on — it doesn't rely on
    having seen the attack class before, only on whether the traffic
    looks anomalous relative to normal.

    PRODUCTION NOTE:
        A Variational Autoencoder (VAE) would provide a principled
        probabilistic anomaly score via the ELBO / KL-divergence term,
        which is easier to calibrate into a threshold.
    """

    def __init__(self, input_dim: int = OUTPUT_DIM):
        super().__init__()

        # Encoder: compresses the fused embedding to a bottleneck
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 32),
            nn.ReLU(),
            nn.Linear(32, 16),
            nn.ReLU(),
        )

        # Decoder: reconstructs the original embedding from the bottleneck
        self.decoder = nn.Sequential(
            nn.Linear(16, 32),
            nn.ReLU(),
            nn.Linear(32, input_dim),
            # No activation on the last layer — we want unbounded reconstruction
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        """Returns the reconstructed embedding."""
        bottleneck = self.encoder(x)
        return self.decoder(bottleneck)

    def anomaly_score(self, x: torch.Tensor) -> torch.Tensor:
        """
        Computes per-sample reconstruction error (MSE).

        Higher score → more anomalous.

        Returns shape: (batch,) — one scalar per sample.
        """
        x_hat = self.forward(x)
        # Mean squared error per sample (mean across feature dimension)
        return F.mse_loss(x_hat, x, reduction="none").mean(dim=1)


# =============================================================================
# Anomaly Detection — Option 2: Isolation Forest (scikit-learn wrapper)
# =============================================================================

class IsolationForestDetector:
    """
    Drop-in replacement for AnomalyAutoencoder using scikit-learn's
    Isolation Forest algorithm.

    WHY Isolation Forest?
        - Isolates anomalies by randomly partitioning the feature space.
        - Anomalies require fewer splits to isolate (shorter average path length).
        - No gradient training needed — fast to fit, easy to explain in a report.
        - Works well on tabular data; doesn't need a neural backbone.

    HOW TO SWAP IN:
        In 3_train_model.py, set USE_ISOLATION_FOREST = True.
        The decision engine will call .anomaly_score(features) on this object
        via the same interface as AnomalyAutoencoder.

    PRODUCTION NOTE:
        Isolation Forest can be memory-hungry on large feature vectors.
        Extended Isolation Forest (eIF) fixes the axis-parallel bias but is
        not in sklearn — use the `eif` package for production.
    """

    def __init__(self, contamination: float = 0.05, n_estimators: int = 100):
        """
        contamination: expected fraction of anomalies in training data.
            0.05 = assume 5% of training samples are anomalous.
            Set lower if you train on clean normal-only data.
        n_estimators: number of isolation trees (100 is a good default).
        """
        from sklearn.ensemble import IsolationForest
        self.model = IsolationForest(
            contamination=contamination,
            n_estimators=n_estimators,
            random_state=42,
            n_jobs=-1,  # Use all CPU cores
        )
        self._fitted = False

    def fit(self, X):
        """
        Train on benign-only feature vectors.
        X: numpy array of shape (n_samples, n_features)
        """
        self.model.fit(X)
        self._fitted = True

    def anomaly_score(self, X) -> "np.ndarray":
        """
        Returns per-sample anomaly scores in [0, 1].

        sklearn's decision_function returns negative scores for anomalies
        (lower = more anomalous).  We negate and normalise to [0,1] so
        that higher score = more anomalous, consistent with the autoencoder.
        """
        import numpy as np
        if not self._fitted:
            raise RuntimeError("Call .fit() before .anomaly_score()")
        # decision_function: lower = more anomalous (negative for outliers)
        raw_scores = self.model.decision_function(X)   # shape: (n,)
        # Negate so higher = more anomalous
        neg_scores = -raw_scores
        # Min-max normalise to [0, 1]
        s_min, s_max = neg_scores.min(), neg_scores.max()
        if s_max == s_min:
            return np.zeros_like(neg_scores)
        return (neg_scores - s_min) / (s_max - s_min)


# =============================================================================
# Complete model: ThreatDetector (used at inference time)
# =============================================================================

class ThreatDetector(nn.Module):
    """
    Wraps ThreatEncoder + ClassifierHead + AnomalyAutoencoder into one
    module for convenient saving/loading and inference.

    Usage
    -----
        model = ThreatDetector(n_classes=7)
        logits, anomaly_scores = model(net_feat, http_feat, auth_feat, time_feat)
    """

    def __init__(self, n_classes: int):
        super().__init__()
        self.encoder    = ThreatEncoder()
        self.classifier = ClassifierHead(n_classes=n_classes)
        self.autoencoder = AnomalyAutoencoder(input_dim=OUTPUT_DIM)

    def forward(
        self,
        net_feat: torch.Tensor,
        http_feat: torch.Tensor,
        auth_feat: torch.Tensor,
        time_feat: torch.Tensor,
    ) -> tuple[torch.Tensor, torch.Tensor]:
        """
        Returns
        -------
        logits        : (batch, n_classes)  raw classifier outputs
        anomaly_score : (batch,)            reconstruction error per sample
        """
        fused = self.encoder(net_feat, http_feat, auth_feat, time_feat)
        logits        = self.classifier(fused)
        anomaly_score = self.autoencoder.anomaly_score(fused)
        return logits, anomaly_score

    def encode(
        self,
        net_feat: torch.Tensor,
        http_feat: torch.Tensor,
        auth_feat: torch.Tensor,
        time_feat: torch.Tensor,
    ) -> torch.Tensor:
        """Return only the fused embedding (useful during anomaly head training)."""
        return self.encoder(net_feat, http_feat, auth_feat, time_feat)

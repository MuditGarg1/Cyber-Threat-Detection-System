# =============================================================================
# Dockerfile — Cyber Threat Detection Pipeline
# =============================================================================
# Multi-stage build to keep the final image lean.
# Stage 1: install heavy dependencies (torch, sklearn)
# Stage 2: copy app code on top
#
# Build:  docker build -t threat-detector .
# Run:    via docker-compose.yml
# =============================================================================

FROM python:3.12-slim AS base

# System dependencies needed by confluent-kafka (librdkafka) and matplotlib
RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc \
        g++ \
        librdkafka-dev \
        libgomp1 \
        # matplotlib backend
        libglib2.0-0 \
        libsm6 \
        libxrender1 \
        libxext6 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# ── Install Python dependencies ────────────────────────────────────────────
# Copy only requirements first to leverage Docker layer caching
COPY requirements.txt .

# Install CPU-only PyTorch from the official index to avoid the 2 GB CUDA build
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir \
        torch==2.3.0 \
        torchvision==0.18.0 \
        --index-url https://download.pytorch.org/whl/cpu && \
    pip install --no-cache-dir -r requirements.txt

# ── Copy application source ────────────────────────────────────────────────
COPY src/       src/
COPY data/      data/

# Create directories that scripts write to at runtime
RUN mkdir -p models plots

# Set PYTHONIOENCODING to utf-8 so print() never hits cp1252 issues on Windows hosts
ENV PYTHONIOENCODING=utf-8
ENV PYTHONUNBUFFERED=1

# Default command — overridden per-service in docker-compose.yml
CMD ["python", "--version"]

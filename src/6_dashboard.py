"""
src/6_dashboard.py
===================

Real-time Streamlit dashboard for the threat alert stream.

Features
--------
- Live scrolling table of recent alerts
- Running counters:
    KNOWN_ATTACK / UNKNOWN_THREAT / BENIGN
- Bar chart of detected attack class distribution
- Anomaly score timeline chart
- Stateless Redis querying for fast reruns

Important
---------
Streamlit reruns this script periodically.
This version fetches alerts from Redis instead of running a Kafka 
consumer in a background thread, making it completely stateless and 
robust across multiple browser sessions.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import redis
import streamlit as st

# Add project root to path so we can import utils
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.utils.kafka_config import TOPIC_ALERTS  # noqa: E402

# =============================================================================
# Streamlit page configuration
# =============================================================================

st.set_page_config(
    page_title="CyberThreat Monitor",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


# =============================================================================
# Custom CSS
# =============================================================================

st.markdown(
    """
    <style>

        /* Dark background */
        .stApp {
            background-color: #0d1117;
            color: #c9d1d9;
        }

        /* Metric cards */
        [data-testid="metric-container"] {
            background: #161b22;
            border: 1px solid #30363d;
            border-radius: 8px;
            padding: 16px;
        }

        /* Verdict badge colours */
        .badge-known {
            background: #b91c1c;
            color: #fff;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 0.8em;
        }

        .badge-unknown {
            background: #b45309;
            color: #fff;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 0.8em;
        }

        .badge-benign {
            background: #15803d;
            color: #fff;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 0.8em;
        }

        /* Table header */
        thead tr th {
            background-color: #161b22 !important;
        }

        /* Scrollable alert table */
        .alert-table {
            max-height: 400px;
            overflow-y: auto;
        }

    </style>
    """,
    unsafe_allow_html=True,
)


# =============================================================================
# Redis State
# =============================================================================

REDIS_HOST = os.environ.get("REDIS_HOST", "localhost")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))

@st.cache_resource
def get_redis_client():
    """Get a persistent Redis connection."""
    return redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)

# =============================================================================
# Get alerts as DataFrame
# =============================================================================

def get_alerts_df() -> pd.DataFrame:
    """
    Get a stateless snapshot of the current alerts from Redis.
    """
    try:
        r = get_redis_client()
        # Fetch up to 500 latest alerts from the Redis list
        raw_alerts = r.lrange("recent_alerts", 0, 499)
        
        if not raw_alerts:
            return pd.DataFrame()
            
        # Parse JSON
        alerts = [json.loads(a) for a in raw_alerts]
        return pd.DataFrame(alerts)
        
    except Exception as e:
        st.error(f"Failed to connect to Redis at {REDIS_HOST}:{REDIS_PORT}: {e}")
        return pd.DataFrame()


# =============================================================================
# Colour mapping
# =============================================================================

VERDICT_COLOURS = {
    "KNOWN_ATTACK": "#ef4444",
    "UNKNOWN_THREAT": "#f97316",
    "BENIGN": "#22c55e",
}


VERDICT_EMOJI = {
    "KNOWN_ATTACK": "⚠️",
    "UNKNOWN_THREAT": "🚨",
    "BENIGN": "✅",
}


# =============================================================================
# Header
# =============================================================================

def render_header() -> None:

    col1, col2 = st.columns([3, 1])

    with col1:

        st.markdown(
            "# 🛡️ CyberThreat Monitor"
        )

        st.markdown(
            "Real-time threat detection powered by "
            "Kafka + Multi-Modal AI"
        )

    with col2:

        st.markdown(
            f"**Last refresh:** "
            f"`{time.strftime('%H:%M:%S')}`"
        )


# =============================================================================
# Counters
# =============================================================================

def render_counters(df: pd.DataFrame) -> None:

    c1, c2, c3, c4 = st.columns(4)

    total = len(df)

    if total > 0:

        known_count = (
            df["verdict"] == "KNOWN_ATTACK"
        ).sum()

        unknown_count = (
            df["verdict"] == "UNKNOWN_THREAT"
        ).sum()

        benign_count = (
            df["verdict"] == "BENIGN"
        ).sum()

    else:

        known_count = 0
        unknown_count = 0
        benign_count = 0

    c1.metric(
        "Recent alerts (max 500)",
        total
    )

    c2.metric(
        "⚠️ Known Attacks",
        known_count,
        delta=None,
        delta_color="inverse",
    )

    c3.metric(
        "🚨 Unknown Threats",
        unknown_count,
        delta=None,
        delta_color="inverse",
    )

    c4.metric(
        "✅ Benign",
        benign_count,
    )


# =============================================================================
# Alert table
# =============================================================================

def render_alert_table(
    df: pd.DataFrame,
    max_rows: int,
) -> None:

    st.markdown(
        "### 📋 Recent Alerts"
    )

    if df.empty:

        st.info(
            "Waiting for alerts from Kafka... "
            "Is the decision engine running?"
        )

        return

    display_cols = [
        "alert_time",
        "src_ip",
        "verdict",
        "class",
        "confidence",
        "anomaly_score",
        "true_label",
    ]

    # Keep only columns that actually exist
    display_cols = [
        c
        for c in display_cols
        if c in df.columns
    ]

    display_df = (
        df[display_cols]
        .head(max_rows)
        .copy()
    )

    # -------------------------------------------------------------------------
    # Format alert time
    # -------------------------------------------------------------------------

    if "alert_time" in display_df.columns:

        try:

            display_df["alert_time"] = (
                pd.to_datetime(
                    display_df["alert_time"],
                    unit="s", utc=True,
                )
                .dt
                .tz_convert("Asia/Kolkata")
                .dt.strftime("%H:%M:%S")
            )

        except Exception:
            pass

    # -------------------------------------------------------------------------
    # Format confidence
    # -------------------------------------------------------------------------

    if "confidence" in display_df.columns:

        display_df["confidence"] = pd.to_numeric(
            display_df["confidence"],
            errors="coerce",
        )

        display_df["confidence"] = (
            display_df["confidence"]
            .map(
                lambda x:
                f"{x:.3f}"
                if pd.notna(x)
                else ""
            )
        )

    # -------------------------------------------------------------------------
    # Format anomaly score
    # -------------------------------------------------------------------------

    if "anomaly_score" in display_df.columns:

        display_df["anomaly_score"] = pd.to_numeric(
            display_df["anomaly_score"],
            errors="coerce",
        )

        display_df["anomaly_score"] = (
            display_df["anomaly_score"]
            .map(
                lambda x:
                f"{x:.3f}"
                if pd.notna(x)
                else ""
            )
        )

    # -------------------------------------------------------------------------
    # Colour rows based on verdict
    # -------------------------------------------------------------------------

    def colour_verdict(row):

        verdict = row.get(
            "verdict",
            "BENIGN",
        )

        colours = {
            "KNOWN_ATTACK": "#3b0a0a",
            "UNKNOWN_THREAT": "#2d1b00",
            "BENIGN": "#0a1f0a",
        }

        background = colours.get(
            verdict,
            "#0d1117",
        )

        return [
            f"background-color: {background}"
        ] * len(row)

    styled = display_df.style.apply(
        colour_verdict,
        axis=1,
    )

    st.dataframe(
        styled,
        use_container_width=True,
        height=380,
    )


# =============================================================================
# Attack distribution
# =============================================================================

def render_attack_distribution(
    df: pd.DataFrame,
) -> None:

    st.markdown(
        "### 📊 Attack Class Distribution"
    )

    if (
        df.empty
        or "class" not in df.columns
    ):

        st.empty()

        return

    # Only attacks
    attack_df = df[
        df["verdict"] != "BENIGN"
    ].copy()

    if attack_df.empty:

        st.success(
            "No attacks detected yet — "
            "all traffic is benign."
        )

        return

    counts = (
        attack_df["class"]
        .value_counts()
        .reset_index()
    )

    counts.columns = [
        "Attack Class",
        "Count",
    ]

    fig = px.bar(
        counts,
        x="Attack Class",
        y="Count",
        color="Count",
        color_continuous_scale=[
            "#f97316",
            "#ef4444",
        ],
        title="",
        template="plotly_dark",
        text="Count",
    )

    fig.update_traces(
        textposition="outside"
    )

    fig.update_layout(
        plot_bgcolor="#0d1117",
        paper_bgcolor="#0d1117",
        font_color="#c9d1d9",
        showlegend=False,
        coloraxis_showscale=False,
        margin=dict(
            l=20,
            r=20,
            t=10,
            b=40,
        ),
    )

    st.plotly_chart(
        fig,
        use_container_width=True,
    )


# =============================================================================
# Anomaly timeline
# =============================================================================

def render_anomaly_timeline(
    df: pd.DataFrame,
) -> None:

    st.markdown(
        "### 📈 Anomaly Score Timeline"
    )

    if (
        df.empty
        or "anomaly_score" not in df.columns
    ):

        st.empty()

        return

    required_columns = [
        "alert_time",
        "anomaly_score",
        "verdict",
    ]

    if not all(
        column in df.columns
        for column in required_columns
    ):

        st.empty()

        return

    timeline_df = df[
        required_columns
    ].copy()

    # -------------------------------------------------------------------------
    # Convert values
    # -------------------------------------------------------------------------

    timeline_df["alert_time"] = pd.to_datetime(
        timeline_df["alert_time"],
        unit="s",
        errors="coerce", utc=True,
    ).dt.tz_convert("Asia/Kolkata")

    timeline_df["anomaly_score"] = pd.to_numeric(
        timeline_df["anomaly_score"],
        errors="coerce",
    )

    timeline_df = timeline_df.dropna()

    if timeline_df.empty:

        st.empty()

        return

    # -------------------------------------------------------------------------
    # Create figure
    # -------------------------------------------------------------------------

    fig = go.Figure()

    for verdict, colour in VERDICT_COLOURS.items():

        mask = (
            timeline_df["verdict"]
            == verdict
        )

        if mask.any():

            sub = timeline_df[mask]

            fig.add_trace(
                go.Scatter(
                    x=sub["alert_time"],
                    y=sub["anomaly_score"],
                    mode="markers",
                    name=(
                        f"{VERDICT_EMOJI[verdict]} "
                        f"{verdict}"
                    ),
                    marker=dict(
                        color=colour,
                        size=6,
                        opacity=0.8,
                    ),
                )
            )

    fig.update_layout(
        template="plotly_dark",
        plot_bgcolor="#0d1117",
        paper_bgcolor="#0d1117",
        font_color="#c9d1d9",
        xaxis_title="Time",
        yaxis_title="Anomaly Score",
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=1.02,
        ),
        margin=dict(
            l=20,
            r=20,
            t=10,
            b=40,
        ),
        height=300,
    )

    st.plotly_chart(
        fig,
        use_container_width=True,
    )


# =============================================================================
# Verdict Pie Chart
# =============================================================================

def render_verdict_pie(
    df: pd.DataFrame,
) -> None:

    if (
        df.empty
        or "verdict" not in df.columns
    ):

        return

    counts = (
        df["verdict"]
        .value_counts()
        .reset_index()
    )

    counts.columns = [
        "Verdict",
        "Count",
    ]

    fig = px.pie(
        counts,
        names="Verdict",
        values="Count",
        color="Verdict",
        color_discrete_map=VERDICT_COLOURS,
        hole=0.4,
        template="plotly_dark",
    )

    fig.update_layout(
        paper_bgcolor="#0d1117",
        font_color="#c9d1d9",
        showlegend=True,
        margin=dict(
            l=10,
            r=10,
            t=10,
            b=10,
        ),
        height=280,
    )

    st.plotly_chart(
        fig,
        use_container_width=True,
    )


# =============================================================================
# Sidebar
# =============================================================================

def render_sidebar() -> tuple[int, int]:

    st.sidebar.markdown(
        "## ⚙️ Settings"
    )

    refresh_sec = st.sidebar.slider(
        "Refresh interval (s)",
        1,
        30,
        3,
    )

    max_rows = st.sidebar.slider(
        "Max rows in table",
        10,
        200,
        50,
    )

    # -------------------------------------------------------------------------
    # Verdict legend
    # -------------------------------------------------------------------------

    st.sidebar.markdown("---")

    st.sidebar.markdown(
        "### 🎨 Verdict Legend"
    )

    st.sidebar.markdown(
        "🔴 **KNOWN_ATTACK** — "
        "Classifier confident on a known class"
    )

    st.sidebar.markdown(
        "🟠 **UNKNOWN_THREAT** — "
        "Anomaly score high, class unknown"
    )

    st.sidebar.markdown(
        "🟢 **BENIGN** — "
        "Normal traffic"
    )

    # -------------------------------------------------------------------------
    # Kafka config
    # -------------------------------------------------------------------------

    st.sidebar.markdown("---")

    st.sidebar.markdown(
        "### 📡 Kafka Config"
    )

    st.sidebar.code(
        f"Topic: {TOPIC_ALERTS}\n"
        f"Broker: localhost:9092"
    )

    # -------------------------------------------------------------------------
    # Production note
    # -------------------------------------------------------------------------

    st.sidebar.markdown("---")

    st.sidebar.markdown(
        "**Note:** This dashboard is simplified "
        "for demo purposes.\n\n"
        "In production, use **Grafana + Elasticsearch** "
        "for scalable, persistent SOC dashboarding."
    )

    return refresh_sec, max_rows


# =============================================================================
# Main
# =============================================================================

def main() -> None:

    # -------------------------------------------------------------------------
    # Initialize cached Kafka resource.
    #
    # IMPORTANT:
    # This creates the Kafka consumer only once.
    # Streamlit reruns will reuse the same resource.
    # -------------------------------------------------------------------------

    # Warm up Redis connection (cache_resource keeps it alive across reruns)
    get_redis_client()

    # -------------------------------------------------------------------------
    # Sidebar
    # -------------------------------------------------------------------------

    refresh_sec, max_rows = render_sidebar()

    # -------------------------------------------------------------------------
    # Header
    # -------------------------------------------------------------------------

    render_header()

    st.markdown("---")

    # -------------------------------------------------------------------------
    # Get current alerts
    # -------------------------------------------------------------------------

    df = get_alerts_df()

    # -------------------------------------------------------------------------
    # Counters
    # -------------------------------------------------------------------------

    render_counters(df)
    try:
        counts = get_redis_client().hgetall("alert_counts_v2")
        st.caption(f"Alerts processed since counter upgrade: {counts.get('total', 0)} | Times: IST")
    except Exception:
        pass
    if not df.empty:
        verdict = st.selectbox("Filter verdict", ["All"] + sorted(df["verdict"].dropna().unique().tolist()))
        ip = st.text_input("Filter source IP")
        if verdict != "All":
            df = df[df["verdict"] == verdict]
        if ip:
            df = df[df["src_ip"].astype(str).str.contains(ip, regex=False)]

    st.markdown("---")

    # -------------------------------------------------------------------------
    # Recent alerts + Verdict Split
    # -------------------------------------------------------------------------

    col_left, col_right = st.columns(
        [3, 1]
    )

    with col_left:

        render_alert_table(
            df,
            max_rows=max_rows,
        )

    with col_right:

        st.markdown(
            "### 🥧 Verdict Split"
        )

        render_verdict_pie(df)

    # -------------------------------------------------------------------------
    # Charts
    # -------------------------------------------------------------------------

    st.markdown("---")

    col_a, col_b = st.columns(2)

    with col_a:

        render_attack_distribution(df)

    with col_b:

        render_anomaly_timeline(df)

    # -------------------------------------------------------------------------
    # Auto refresh
    # -------------------------------------------------------------------------

    if st.checkbox("Auto refresh", value=True):
        time.sleep(refresh_sec)
        st.rerun()


# =============================================================================
# Program entry point
# =============================================================================

if __name__ == "__main__":
    main()
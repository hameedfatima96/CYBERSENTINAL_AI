import json
from pathlib import Path

import pandas as pd
import streamlit as st
from streamlit_autorefresh import st_autorefresh

# ============================================================
# CYBERSENTINEL-AI | PORTFOLIO DASHBOARD
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parents[1]

INCIDENT_LOG = PROJECT_ROOT / "logs" / "incidents.jsonl"
AI_REPORT_LOG = PROJECT_ROOT / "logs" / "ai_security_reports.jsonl"


# ============================================================
# PAGE CONFIG
# ============================================================

st.set_page_config(
    page_title="CyberSentinel-AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ============================================================
# AUTOMATIC DASHBOARD REFRESH
# ============================================================

st_autorefresh(
    interval=5000,
    limit=None,
    key="cybersentinel_refresh",
)

# ============================================================
# CUSTOM CSS
# ============================================================

st.markdown(
    """
    <style>

    .main {
        padding-top: 1rem;
    }

    .hero {
        padding: 1.5rem;
        border-radius: 12px;
        border: 1px solid rgba(128,128,128,0.25);
        margin-bottom: 1rem;
    }

    .hero-title {
        font-size: 2.2rem;
        font-weight: 700;
        margin-bottom: 0.2rem;
    }

    .hero-subtitle {
        font-size: 1rem;
        opacity: 0.75;
    }

    .simulation-banner {
        padding: 1rem 1.2rem;
        border-radius: 10px;
        border: 1px solid #d99a00;
        background-color: rgba(217,154,0,0.10);
        margin: 1rem 0;
    }

    .simulation-title {
        font-weight: 700;
        font-size: 1.05rem;
    }

    .status-card {
        padding: 1rem;
        border-radius: 10px;
        border: 1px solid rgba(128,128,128,0.25);
        text-align: center;
        min-height: 100px;
    }

    .status-online {
        font-size: 1.1rem;
        font-weight: 700;
    }

    .status-label {
        opacity: 0.7;
        font-size: 0.85rem;
        margin-top: 0.3rem;
    }

    .live-card {
        padding: 1.2rem;
        border-radius: 12px;
        border: 1px solid rgba(128,128,128,0.25);
        margin-bottom: 1rem;
    }

    .live-title {
        font-size: 1.2rem;
        font-weight: 700;
        margin-bottom: 0.8rem;
    }

    .attack-label {
        font-size: 1.4rem;
        font-weight: 700;
    }

    .benign-label {
        font-size: 1.4rem;
        font-weight: 700;
    }

    .pipeline {
        padding: 1rem;
        border-radius: 10px;
        border: 1px solid rgba(128,128,128,0.25);
        text-align: center;
        margin-bottom: 1rem;
    }

    .footer {
        text-align: center;
        opacity: 0.6;
        padding: 2rem 0 1rem 0;
    }

    </style>
    """,
    unsafe_allow_html=True,
)


# ============================================================
# DATA FUNCTIONS
# ============================================================

def load_jsonl(path):
    records = []

    if not path.exists():
        return records

    with open(path, "r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()

            if not line:
                continue

            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    return records



def get_incidents():
    return load_jsonl(INCIDENT_LOG)



def get_ai_reports():
    return load_jsonl(AI_REPORT_LOG)


incidents = get_incidents()
ai_reports = get_ai_reports()


# ============================================================
# SIDEBAR
# ============================================================

with st.sidebar:

    st.markdown("## 🛡️ CyberSentinel-AI")

    st.markdown(
        """
        **Defensive AI Security Monitoring**

        Detection → Alert → Threat Intelligence →
        Simulated Response → AI Analysis
        """
    )

    st.divider()

    st.markdown("### System Mode")

    st.warning("🟡 SIMULATED")

    st.caption(
        "Response actions are simulated only. "
        "No real network blocking or quarantine is performed."
    )

    st.divider()

    st.markdown("### Data Sources")

    st.write("• CIC-IDS2017")
    st.write("• CICFlowMeter")
    st.write("• PyTorch")
    st.write("• Ollama")
    st.write("• Local JSONL incident logs")

    st.divider()

    if st.button("🔄 Refresh dashboard", use_container_width=True):
        st.cache_data.clear()
        st.rerun()


# ============================================================
# HERO
# ============================================================

st.markdown(
    """
    <div class="hero">

    <div class="hero-title">🛡️ CyberSentinel-AI</div>

    <div class="hero-subtitle">
    AI-Assisted Network Intrusion Detection and Defensive
    Security Monitoring
    </div>

    </div>
    """,
    unsafe_allow_html=True,
)


# ============================================================
# SIMULATION BANNER
# ============================================================

st.markdown(
    """
    <div class="simulation-banner">

    <div class="simulation-title">
    ⚠️ SIMULATED RESPONSE MODE
    </div>

    No real network blocking, quarantine, isolation,
    or other defensive action is executed.

    </div>
    """,
    unsafe_allow_html=True,
)


# ============================================================
# SYSTEM STATUS
# ============================================================

st.subheader("System Status")

status1, status2, status3, status4 = st.columns(4)

with status1:
    st.markdown(
        """
        <div class="status-card">

        <div class="status-online">🟢 ONLINE</div>

        <div class="status-label">
        Detection Model
        </div>

        </div>
        """,
        unsafe_allow_html=True,
    )

with status2:
    st.markdown(
        """
        <div class="status-card">

        <div class="status-online">🟢 ONLINE</div>

        <div class="status-label">
        Threat Intelligence
        </div>

        </div>
        """,
        unsafe_allow_html=True,
    )

with status3:
    st.markdown(
        """
        <div class="status-card">

        <div class="status-online">🟢 ONLINE</div>

        <div class="status-label">
        Ollama AI Analyst
        </div>

        </div>
        """,
        unsafe_allow_html=True,
    )

with status4:
    st.markdown(
        """
        <div class="status-card">

        <div class="status-online">🟡 SIMULATED</div>

        <div class="status-label">
        Response Engine
        </div>

        </div>
        """,
        unsafe_allow_html=True,
    )


# ============================================================
# SECURITY METRICS
# ============================================================

st.subheader("Security Overview")

total_incidents = len(incidents)

critical_count = sum(
    incident.get("severity") == "CRITICAL"
    for incident in incidents
)

high_count = sum(
    incident.get("severity") == "HIGH"
    for incident in incidents
)

medium_count = sum(
    incident.get("severity") == "MEDIUM"
    for incident in incidents
)

low_count = sum(
    incident.get("severity") == "LOW"
    for incident in incidents
)

m1, m2, m3, m4, m5 = st.columns(5)

m1.metric("Total Incidents", total_incidents)
m2.metric("Critical", critical_count)
m3.metric("High", high_count)
m4.metric("Medium", medium_count)
m5.metric("AI Reports", len(ai_reports))


# ============================================================
# MODEL PERFORMANCE
# ============================================================

st.subheader("🧠 Detection Model Performance")

p1, p2, p3, p4 = st.columns(4)

p1.metric("Test Accuracy", "98.01%")
p2.metric("ROC-AUC", "0.998")
p3.metric("Attack Recall", "95.83%")
p4.metric("Macro F1", "96.50%")

st.caption(
    "CIC-IDS2017 test-split benchmark. "
    "These metrics do not guarantee real-world detection performance."
)


# ============================================================
# LIVE DETECTION
# ============================================================

st.subheader("🔴 Latest Detection")

if incidents:

    latest = incidents[-1]

    confidence = float(
        latest.get("confidence", 0)
    )

    source_ip = latest.get(
        "source_ip",
        "Unknown"
    )

    protocol = latest.get(
        "protocol",
        "Unknown"
    )

    prediction = latest.get(
        "threat",
        "Unknown"
    )

    severity = latest.get(
        "severity",
        "Unknown"
    )

    response = latest.get(
        "action",
        "Unknown"
    )

    live1, live2, live3, live4 = st.columns(4)

    with live1:
        st.markdown("**Source IP**")
        st.code(source_ip)

    with live2:
        st.markdown("**Protocol**")
        st.code(str(protocol))

    with live3:
        st.markdown("**Prediction**")

        st.markdown(
            f'<div class="attack-label">⚠️ {prediction}</div>',
            unsafe_allow_html=True,
        )

    with live4:
        st.markdown("**Confidence**")
        st.metric(
            "Model confidence",
            f"{confidence:.2f}%"
        )

    st.info(
        f"Severity: **{severity}** | "
        f"Response: **{response}** | "
        f"Status: **SIMULATED**"
    )

    st.caption(
        "Important: an ATTACK prediction is a model classification, "
        "not proof of malicious activity or compromise."
    )

else:

    st.info("No detection events available.")


# ============================================================
# PIPELINE
# ============================================================

st.subheader("⚙️ Detection Pipeline")

pipeline1, pipeline2, pipeline3, pipeline4, pipeline5, pipeline6 = st.columns(6)

pipeline1.markdown(
    '<div class="pipeline">📡<br><b>Traffic</b></div>',
    unsafe_allow_html=True,
)

pipeline2.markdown(
    '<div class="pipeline">🔬<br><b>Flow Features</b></div>',
    unsafe_allow_html=True,
)

pipeline3.markdown(
    '<div class="pipeline">🧠<br><b>PyTorch Model</b></div>',
    unsafe_allow_html=True,
)

pipeline4.markdown(
    '<div class="pipeline">🚨<br><b>Alert</b></div>',
    unsafe_allow_html=True,
)

pipeline5.markdown(
    '<div class="pipeline">🔎<br><b>Threat Intel</b></div>',
    unsafe_allow_html=True,
)

pipeline6.markdown(
    '<div class="pipeline">🤖<br><b>Ollama AI</b></div>',
    unsafe_allow_html=True,
)


# ============================================================
# SEVERITY DISTRIBUTION
# ============================================================

st.subheader("📊 Incident Severity Distribution")

severity_df = pd.DataFrame(
    {
        "Severity": [
            "CRITICAL",
            "HIGH",
            "MEDIUM",
            "LOW",
        ],
        "Incidents": [
            critical_count,
            high_count,
            medium_count,
            low_count,
        ],
    }
)

st.bar_chart(
    severity_df.set_index("Severity"),
    use_container_width=True,
)


# ============================================================
# RECENT INCIDENTS
# ============================================================

st.subheader("🚨 Recent Security Incidents")

if incidents:

    rows = []

    for incident in reversed(incidents[-10:]):

        rows.append(
            {
                "Time": incident.get(
                    "timestamp",
                    "Unknown"
                ),
                "Threat": incident.get(
                    "threat",
                    "Unknown"
                ),
                "Severity": incident.get(
                    "severity",
                    "Unknown"
                ),
                "Confidence": (
                    f"{float(incident.get('confidence', 0)):.2f}%"
                ),
                "Source": incident.get(
                    "source_ip",
                    "Unknown"
                ),
                "Protocol": incident.get(
                    "protocol",
                    "Unknown"
                ),
                "Response": incident.get(
                    "action",
                    "Unknown"
                ),
                "Status": incident.get(
                    "status",
                    "Unknown"
                ),
            }
        )

    df = pd.DataFrame(rows)

    st.dataframe(
        df,
        use_container_width=True,
        hide_index=True,
        height=360,
    )

else:

    st.info("No incidents recorded.")


# ============================================================
# AI ANALYST
# ============================================================

st.subheader("🤖 AI Security Analyst")

if ai_reports:

    latest_report = ai_reports[-1]

    report_incident = latest_report.get(
        "incident",
        {}
    )

    analysis = latest_report.get(
        "analysis",
        "No analysis available."
    )

    ai1, ai2, ai3 = st.columns(3)

    with ai1:
        st.metric(
            "Severity",
            report_incident.get(
                "severity",
                "Unknown"
            ),
        )

    with ai2:
        st.metric(
            "Confidence",
            f"{float(report_incident.get('confidence', 0)):.2f}%",
        )

    with ai3:
        st.metric(
            "Status",
            report_incident.get(
                "status",
                "Unknown"
            ),
        )

    with st.expander(
        "View latest AI security analysis",
        expanded=True,
    ):

        st.markdown(analysis)

else:

    st.info(
        "No AI reports available. "
        "Run the inference pipeline first."
    )


# ============================================================
# THREAT INTELLIGENCE
# ============================================================

st.subheader("🔎 Threat Intelligence")

if incidents:

    latest = incidents[-1]

    intelligence = latest.get(
        "threat_intelligence",
        {}
    )

    validation = intelligence.get(
        "ip_validation",
        {}
    )

    reputation = intelligence.get(
        "reputation",
        {}
    )

    geolocation = intelligence.get(
        "geolocation",
        {}
    )

    ti1, ti2, ti3, ti4 = st.columns(4)

    with ti1:
        st.markdown("**IP Address**")
        st.code(
            latest.get(
                "source_ip",
                "Unknown"
            )
        )

    with ti2:
        st.markdown("**Valid IP**")
        st.write(
            validation.get(
                "valid",
                "Unknown"
            )
        )

    with ti3:
        st.markdown("**Private IP**")
        st.write(
            validation.get(
                "private",
                "Unknown"
            )
        )

    with ti4:
        st.markdown("**Reputation**")
        st.write(
            reputation.get(
                "status",
                "Unknown"
            )
        )

    st.caption(
        "Geolocation: "
        + str(
            geolocation.get(
                "status",
                "NOT_AVAILABLE"
            )
        )
    )

    st.info(
        "Private IP addresses are local network indicators. "
        "They should not be treated as public threat-intelligence "
        "indicators or assigned public geographic locations."
    )

else:

    st.info("No threat intelligence available.")


# ============================================================
# LIMITATIONS
# ============================================================

with st.expander("⚠️ Detection Limitations"):

    st.markdown(
        """
        **Current prototype limitations**

        - The intrusion detector was trained on CIC-IDS2017.
        - The current benchmark uses a test split of that dataset.
        - Live traffic may differ significantly from CIC-IDS2017.
        - An ATTACK prediction can be a false positive.
        - The model prediction does not prove malicious intent.
        - Private IP addresses do not identify an external attacker.
        - Threat intelligence is currently informational.
        - Response actions are simulation-only.
        - No real firewall or endpoint isolation is performed.
        - AI analysis is evidence-based and does not independently
          verify whether an incident is malicious.
        """
    )


# ============================================================
# FOOTER
# ============================================================

st.markdown(
    """
    <div class="footer">

    <b>CyberSentinel-AI</b><br>

    Defensive AI Cybersecurity Portfolio Project<br><br>

    Detection → Alert → Threat Intelligence →
    Simulated Response → AI Security Analysis

    </div>
    """,
    unsafe_allow_html=True,
)
import os
import html
import subprocess
import sys
import time
import threading
import psutil
import requests
import pandas as pd
import streamlit as st
from urllib.parse import urlparse
from google import genai
from google.genai import types
import db
import security_scanner

LOCAL_CHAOS_BASE = "http://127.0.0.1:8000"
STORE_ID = os.environ.get("STORE_ID", "")
GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash")

st.set_page_config(
    page_title="Project Sentinel | Autonomous AIOps Command Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# --- STATIC WARM BISCUIT & TOASTED CREAM THEME ---
st.markdown(
    """
<style>
@import url('https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600;700&display=swap');

html, body, .stApp, [data-testid="stAppViewContainer"] {
    background-color: #EFE6D8 !important;
    color: #2C221E !important;
    font-family: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, sans-serif !important;
}
header[data-testid="stHeader"] { background-color: #EFE6D8 !important; }
section[data-testid="stSidebar"] {
    background-color: #E6DAC8 !important;
    border-right: 1px solid #CBB99E !important;
}
section[data-testid="stSidebar"] * { color: #2C221E !important; }
.stTextInput input, .stSelectbox div[data-baseweb="select"] > div {
    background-color: #F7F1E5 !important;
    color: #2C221E !important;
    border: 1px solid #C8B79E !important;
    border-radius: 10px !important;
}
div[data-testid="stExpander"], div[data-testid="stVerticalBlockBorderWrapper"] {
    background-color: #F7F1E5 !important;
    border: 1px solid #D0C0A8 !important;
    border-radius: 12px !important;
}
.stButton > button {
    border-radius: 10px !important;
    font-weight: 700 !important;
    border: 1px solid #C8B69B !important;
    background-color: #F7F1E5 !important;
    color: #2C221E !important;
}
.stButton > button:hover {
    background-color: #E8DCC8 !important;
    border-color: #B84A27 !important;
}
.stButton > button[kind="primary"] {
    background-color: #B84A27 !important;
    color: #FFFBF5 !important;
    border: none !important;
}
.sentinel-header {
    background-color: #3A2A24;
    border: 1px solid #6E5244;
    border-radius: 14px;
    padding: 1.25rem 1.6rem;
    margin-bottom: 1.1rem;
    color: #FDF8F0;
}
.sentinel-header-title { font-size: 1.65rem; font-weight: 800; color: #FDF8F0; margin: 0; }
.sentinel-header-sub { font-size: 0.9rem; color: #EADBC8; margin-top: 0.25rem; }
.kpi-card {
    background-color: #F7F1E5;
    border: 1px solid #D0C0A8;
    border-radius: 12px;
    padding: 1rem 1.2rem;
}
.kpi-label {
    font-size: 0.74rem;
    font-weight: 800;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: #574940;
    margin-bottom: 0.3rem;
}
.kpi-value { font-size: 1.45rem; font-weight: 800; color: #2C221E; }
.kpi-sub { font-size: 0.76rem; font-weight: 600; color: #574940; margin-top: 0.3rem; }
.service-chip {
    background-color: #F7F1E5;
    border: 1px solid #CBB99E;
    border-left: 4px solid #25637A;
    border-radius: 10px;
    padding: 0.5rem 0.75rem;
    margin-bottom: 0.45rem;
}
</style>
""",
    unsafe_allow_html=True,
)


@st.cache_resource
def get_gemini_client():
    return genai.Client()


@st.cache_resource
def start_background_services():
    """Auto-starts both target_app (if not running) and sentinel_agent in daemon threads."""
    try:
        requests.get(f"{LOCAL_CHAOS_BASE}/", timeout=1)
    except Exception:
        if os.path.exists("target_app.py"):
            subprocess.Popen(
                [sys.executable, "-m", "uvicorn", "target_app:app", "--host", "127.0.0.1", "--port", "8000"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            time.sleep(1.2)

    import sentinel_agent
    t = threading.Thread(target=sentinel_agent.run_sentinel, daemon=True, name="SentinelBackgroundAgent")
    t.start()
    return True


start_background_services()


@st.cache_data(ttl=2)
def cached_telemetry_snapshot():
    return db.get_config(), db.get_targets(), db.get_incidents(limit=30), db.get_metrics_history()


def ask_sentinel_copilot(question: str, depth: str, recent_incidents: list) -> str:
    depth_rules = {
        "Basic": "Explain in simple, plain English (2–3 short bullet points max).",
        "Medium": "Provide a clear, practical SRE troubleshooting response (4–5 concise bullet points) with root cause and fix.",
        "Advanced": "Provide a deep-dive production SRE/security analysis with exact diagnostic commands and hardening steps.",
    }
    incident_context = ""
    if recent_incidents:
        latest = recent_incidents[0]
        incident_context = (
            f"\nLatest Incident Context:\n"
            f"- Service: {latest.get('service_name')} | Error: {latest.get('error_summary')}\n"
            f"- Root Cause: {latest.get('root_cause')} | Executed Fix: {latest.get('recommended_action')}\n"
        )

    prompt = f"""You are Project Sentinel's Autonomous SRE & Security Copilot.
Answer Depth Level: **{depth}** ({depth_rules[depth]})
{incident_context}
User Question: {question}
"""
    try:
        response = get_gemini_client().models.generate_content(
            model=GEMINI_MODEL,
            contents=prompt,
            config=types.GenerateContentConfig(temperature=0.15),
        )
        return response.text or "No response generated."
    except Exception as e:
        return f"⚠️ Copilot error: `{e}`"


cfg, targets, _, _ = cached_telemetry_snapshot()

# --- SIDEBAR: GOVERNANCE, MONITORED ENDPOINTS & CHAOS SIMULATOR ---
with st.sidebar:
    st.markdown("### 🛡️ Sentinel Control Plane")

    auto_heal = st.toggle("Autonomous Self-Healing", value=bool(cfg.get("auto_heal", True)))
    if auto_heal != bool(cfg.get("auto_heal", True)):
        db.update_config({"auto_heal": auto_heal})
        st.cache_data.clear()
        st.rerun()

    if auto_heal:
        st.success("🟢 Autonomous Mode Active (Zero-Touch)")
    else:
        st.warning("🟡 Safeguard Mode (Human Approval Gate)")

    cpu_now = psutil.cpu_percent(interval=0.1)
    ram_now = psutil.virtual_memory().percent
    st.caption(f"🖥️ Host CPU: **{cpu_now:.1f}%** • RAM: **{ram_now:.1f}%**")

    st.divider()

    st.markdown("#### 🔗 Service Topology & Targets")
    for t in targets:
        c_name, c_del = st.columns([4, 1])
        safe_name = html.escape(str(t["name"]))
        safe_url = html.escape(str(t["url"]))
        dep_txt = f"↳ Depends on: {html.escape(str(t['depends_on']))}" if t.get("depends_on") else "↳ Tier-0 Core Service"
        dot = "🟢" if t.get("status", "HEALTHY") == "HEALTHY" else "🔴"
        c_name.markdown(
            f"""
            <div class="service-chip">
                <div style="font-weight:700; font-size:0.83rem;">{dot} {safe_name}</div>
                <div style="font-size:0.71rem; color:#574940;">{dep_txt}</div>
                <div style="font-family:'JetBrains Mono',monospace; font-size:0.68rem; color:#25637A; word-break:break-all;">{safe_url}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        if not t.get("is_local_chaos"):
            if c_del.button("🗑️", key=f"del_t_{t['id']}", help="Remove endpoint"):
                db.delete_target(t["id"])
                st.cache_data.clear()
                st.rerun()

    add_url = st.text_input("Add Cloud Endpoint", placeholder="https://httpstat.us/503")
    if st.button("➕ Watch Endpoint", use_container_width=True):
        raw = add_url.strip().strip("[]()\"' ")
        if raw:
            clean_url = raw if raw.startswith(("http://", "https://")) else f"https://{raw}"
            auto_name = urlparse(clean_url).netloc or clean_url
            db.add_target(auto_name, clean_url, "Payment Gateway API")
            st.cache_data.clear()
            st.rerun()

    st.divider()

    st.markdown("#### 💥 Chaos Engineering Simulator")
    chaos_buttons = [
        ("🔮 Predictive Latency Drift", "predictive_drift", "Gradual latency creep caught before crash!"),
        ("💾 Memory Leak (HTTP 500)", "memory_leak", "Heap exhaustion injected!"),
        ("🗄️ Exhaust DB Pool (HTTP 503)", "db_pool", "Postgres connection pool exhausted!"),
        ("🔁 Stubborn Crash (Fallback Demo)", "stubborn_crash", "Corrupted worker injected (tests fallback verification)!"),
        ("🌐 Rate-Limit Storm (HTTP 429)", "rate_limit", "429 storm triggered!"),
        ("🔐 SSL Cert Drift (HTTP 502)", "ssl_drift", "SSL expiry drift triggered!"),
    ]
    for label, mode_key, toast_msg in chaos_buttons:
        if st.button(label, use_container_width=True):
            try:
                requests.post(f"{LOCAL_CHAOS_BASE}/chaos/{mode_key}", timeout=3)
                st.toast(toast_msg, icon="⚡")
            except Exception as e:
                st.error(f"Target app unreachable: {e}")

    st.divider()
    if st.button("🧹 Reset History & State", use_container_width=True):
        db.clear_incidents()
        db.update_config({"pending_incident": None, "status": "HEALTHY", "approved_fix": False})
        try:
            requests.post(f"{LOCAL_CHAOS_BASE}/recover?strategy=hard_reset", timeout=2)
        except Exception:
            pass
        st.cache_data.clear()
        st.rerun()

# --- HEADER ---
st.markdown(
    """
    <div class="sentinel-header">
        <div class="sentinel-header-title">🛡️ Project Sentinel — Autonomous Operations & Self-Healing Command Center</div>
        <div class="sentinel-header-sub">4-Agent AIOps Pipeline: Predictive Anomaly Detection • Dependency RCA • Permission-Gated Remediation • Closed-Loop Verification</div>
    </div>
    """,
    unsafe_allow_html=True,
)


# --- LIVE TELEMETRY, CHARTS & MULTI-AGENT VERIFICATION ---
@st.fragment(run_every="3s")
def live_telemetry_section():
    live_cfg, live_targets, incidents, metrics_hist = cached_telemetry_snapshot()

    avg_mttr = (
        round(sum(float(i.get("mttr_seconds", 2.5)) for i in incidents) / len(incidents), 2)
        if incidents
        else 0.0
    )
    status = live_cfg.get("status", "HEALTHY")

    if status == "HEALTHY":
        status_text = "🟢 ALL HEALTHY"
    elif status == "AWAITING_APPROVAL":
        status_text = "🟡 APPROVAL GATE"
    else:
        status_text = "🔴 INCIDENT ACTIVE"

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.markdown(
            f"""
            <div class="kpi-card">
                <div class="kpi-label">Fleet Health Status</div>
                <div class="kpi-value">{status_text}</div>
                <div class="kpi-sub">{len(live_targets)} Monitored Nodes</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col2:
        mttr_val = f"⚡ {avg_mttr}s" if incidents else "Standby"
        st.markdown(
            f"""
            <div class="kpi-card">
                <div class="kpi-label">Verified MTTR</div>
                <div class="kpi-value">{mttr_val}</div>
                <div class="kpi-sub">Closed-Loop SLA &lt; 10s</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col3:
        st.markdown(
            f"""
            <div class="kpi-card">
                <div class="kpi-label">AI Reasoning Engine</div>
                <div class="kpi-value">🤖 4-Agent Loop</div>
                <div class="kpi-sub">{GEMINI_MODEL} + Z-Score</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col4:
        st.markdown(
            f"""
            <div class="kpi-card">
                <div class="kpi-label">Self-Healed Incidents</div>
                <div class="kpi-value">✅ {len(incidents)} Verified</div>
                <div class="kpi-sub">100% Audit Logged</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.write("")

    if status == "AWAITING_APPROVAL" and live_cfg.get("pending_incident"):
        pending = live_cfg["pending_incident"]
        with st.container(border=True):
            st.warning(f"### ✋ Human Safeguard Gate — {pending.get('service_name', 'Service')} (Risk: {pending.get('risk_level', 'HIGH')})")
            st.markdown(f"**Target:** `{pending.get('target_url', '')}` | **Detected Anomaly:** `{pending.get('error', '')}`")
            st.markdown(f"**Agent 2 Root Cause:** {pending.get('root_cause', '')}")
            st.markdown(
                f"**Proposed Primary Fix:** `{pending.get('action', '')}` | **Backup Fallback:** `{pending.get('fallback_action', 'HARD_RESET')}` | **Confidence:** `{pending.get('confidence', 95)}%`"
            )
            b1, b2 = st.columns(2)
            with b1:
                if st.button("✅ Approve & Execute Verified Recovery", type="primary", use_container_width=True):
                    db.update_config({"approved_fix": True})
                    st.cache_data.clear()
                    st.toast("Approved! Executing remediation & verification...", icon="🛠️")
                    st.rerun()
            with b2:
                if st.button("❌ Dismiss Alert", use_container_width=True):
                    db.update_config({"status": "HEALTHY", "approved_fix": False, "pending_incident": None})
                    st.cache_data.clear()
                    st.rerun()
        st.divider()

    if metrics_hist:
        chart_c1, chart_c2 = st.columns(2)
        df_m = pd.DataFrame(metrics_hist)
        with chart_c1:
            with st.container(border=True):
                st.markdown("**📈 Real-Time Service Latency (ms)**")
                piv_lat = df_m.pivot_table(index="timestamp", columns="service", values="latency_ms", aggfunc="last")
                st.line_chart(piv_lat, height=180)
        with chart_c2:
            with st.container(border=True):
                st.markdown("**🧠 Predictive Anomaly Z-Score & Host CPU %**")
                piv_anom = df_m.groupby("timestamp")[["anomaly_score", "cpu_pct"]].last()
                st.line_chart(piv_anom, height=180)

    st.subheader("📋 Verified Incident Timeline & Multi-Agent Post-Mortems")

    if not incidents:
        st.info("System healthy. Click any fault button in the sidebar Chaos Simulator to demonstrate live detection, RCA, self-healing, and verification.")
    else:
        for idx, inc in enumerate(incidents[:6]):
            ts = str(inc.get("created_at", ""))[:19].replace("T", " ")
            svc = inc.get("service_name", "Service")
            err = inc.get("error_summary", "Anomaly")
            action = inc.get("recommended_action", "AUTO_RECOVERY")
            root_cause = inc.get("root_cause", "")
            source = inc.get("cited_source", "Sentinel_SRE_Runbook")
            confidence = inc.get("confidence", 95)
            mttr = inc.get("mttr_seconds", "N/A")
            mode = inc.get("healing_mode", "Autonomous Verified")
            post_mortem = inc.get("post_mortem", "")

            with st.expander(
                f"✅ [{ts} UTC]  {svc}  •  {err}  →  Resolved in {mttr}s ({mode})",
                expanded=(idx == 0),
            ):
                m1, m2, m3 = st.columns(3)
                m1.markdown(f"**Executed Workflow**\n`{action}`")
                m2.markdown(f"**AI Confidence**\n`{confidence}%`")
                m3.markdown(f"**Knowledge Source**\n`{source}`")

                st.markdown(f"**Root Cause Analysis:** {root_cause}")
                st.markdown(post_mortem)

                post_mortem_md = f"""# Project Sentinel — Verified Incident Report
- **Timestamp (UTC):** {ts}
- **Service:** {svc} (`{inc.get('target_url', '')}`)
- **Detected Anomaly:** {err}
- **Verified MTTR:** {mttr}s ({mode})
- **Executed Action:** `{action}`

## Root Cause
{root_cause}

## Post-Mortem & Verification Trace
{post_mortem}
"""
                st.download_button(
                    label="📄 Download Incident Report (.md)",
                    data=post_mortem_md,
                    file_name=f"sentinel_incident_{inc.get('id', idx+1)}.md",
                    mime="text/markdown",
                    key=f"dl_{inc.get('id', idx)}",
                )


live_telemetry_section()

st.divider()


# --- MULTI-TARGET VULNERABILITY SCANNER ---
@st.fragment
def security_scanner_section():
    st.subheader("🔐 DevSecOps Vulnerability & Configuration Auditor (HTTPS • CSV • PDF)")
    scan_col_url, scan_col_file = st.columns(2)

    with scan_col_url:
        with st.container(border=True):
            st.markdown("#### 🌐 HTTPS Endpoint Security Audit")
            audit_https_input = st.text_input(
                "Enter HTTPS URL",
                placeholder="https://example.com",
                key="sec_https_input",
            )
            if st.button("🛡️ Scan HTTPS URL", use_container_width=True, type="primary", key="btn_scan_https"):
                target_url_val = (st.session_state.get("sec_https_input") or audit_https_input or "").strip()
                if target_url_val:
                    with st.spinner("Auditing TLS ciphers, OWASP headers & secrets..."):
                        st.session_state["last_sec_scan"] = security_scanner.scan_https_vulnerabilities(target_url_val)

    with scan_col_file:
        with st.container(border=True):
            st.markdown("#### 📄 Config / Log / Document Security Audit")
            uploaded_doc = st.file_uploader("Upload CSV or PDF File", type=["csv", "pdf"], key="sec_file_uploader")
            if st.button("🔎 Scan Uploaded File", use_container_width=True, type="primary", key="btn_scan_file"):
                if uploaded_doc is not None:
                    raw_bytes = uploaded_doc.getvalue()
                    fname = uploaded_doc.name
                    with st.spinner(f"Auditing {fname}..."):
                        if fname.lower().endswith(".csv"):
                            st.session_state["last_sec_scan"] = security_scanner.scan_csv_vulnerabilities(raw_bytes, fname)
                        else:
                            st.session_state["last_sec_scan"] = security_scanner.scan_pdf_vulnerabilities(raw_bytes, fname)

    if "last_sec_scan" in st.session_state:
        scan_res = st.session_state["last_sec_scan"]
        if not scan_res.get("ok"):
            st.error(f"🚫 {scan_res.get('error')}")
        else:
            rep = scan_res["report"]
            sev = rep.overall_severity.upper()
            sev_icon = "🔴" if sev in {"CRITICAL", "HIGH"} else ("🟡" if sev == "MEDIUM" else "🟢")
            with st.container(border=True):
                s_m1, s_m2, s_m3, s_m4 = st.columns(4)
                s_m1.metric("Target", scan_res["type"])
                s_m2.metric("Severity", f"{sev_icon} {sev}")
                s_m3.metric("Risk Score", f"{rep.risk_score} / 100")
                s_m4.metric("Findings", scan_res["findings_count"])
                st.caption(f"📡 {scan_res['telemetry']}")
                st.markdown(f"**Summary:** {rep.executive_summary}")
                st.markdown(rep.findings_breakdown)
                st.markdown("**Remediation:**")
                st.markdown(rep.remediation_steps)


security_scanner_section()

st.divider()

# --- SRE COPILOT ---
st.subheader("💬 Autonomous SRE Copilot")
head_col, clear_col = st.columns([4, 1])
with head_col:
    answer_level = st.radio("Answer Depth:", options=["Basic", "Medium", "Advanced"], index=1, horizontal=True)
with clear_col:
    if st.button("🗑️ Clear Chat", use_container_width=True):
        st.session_state["chat_messages"] = []
        st.rerun()

if "chat_messages" not in st.session_state:
    st.session_state["chat_messages"] = [
        {"role": "assistant", "content": "Ask any SRE, root-cause, Kubernetes/Docker, or incident recovery question below."}
    ]

chat_box = st.container(height=250)
with chat_box:
    for msg in st.session_state["chat_messages"]:
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])

typed_prompt = st.chat_input("Ask an SRE troubleshooting question...")
if typed_prompt:
    st.session_state["chat_messages"].append({"role": "user", "content": f"**[{answer_level}]** {typed_prompt}"})
    _, _, latest_inc, _ = cached_telemetry_snapshot()
    reply = ask_sentinel_copilot(typed_prompt, answer_level, latest_inc)
    st.session_state["chat_messages"].append({"role": "assistant", "content": f"**[{answer_level}]**\n\n{reply}"})
    st.rerun()
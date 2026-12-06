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
GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite")

st.set_page_config(
    page_title="Project Sentinel | Autonomous AIOps Command Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# --- ELEVATED WARM BISCUIT, ESPRESSO & TERRACOTTA COMMAND CENTER UI ---
st.markdown(
    """
<style>
@import url('https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600;700&display=swap');
html, body, .stApp, [data-testid="stAppViewContainer"] { background: radial-gradient(circle at top right, #F5EDE0 0%, #EFE6D8 55%, #E8DDD0 100%) !important; color: #261D19 !important; font-family: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, sans-serif !important; }
header[data-testid="stHeader"] { background: transparent !important; }
section[data-testid="stSidebar"] { background: linear-gradient(180deg, #E7DBC9 0%, #DFD1BC 100%) !important; border-right: 1px solid #C5B296 !important; }
section[data-testid="stSidebar"] * { color: #261D19 !important; }
.stTextInput input, .stSelectbox div[data-baseweb="select"] > div { background-color: #FAF5EC !important; color: #261D19 !important; border: 1px solid #C6B49A !important; border-radius: 10px !important; box-shadow: inset 0 1px 2px rgba(44, 34, 30, 0.05) !important; }
.stTextInput input:focus { border-color: #B84A27 !important; box-shadow: 0 0 0 2px rgba(184, 74, 39, 0.18) !important; }
div[data-testid="stExpander"], div[data-testid="stVerticalBlockBorderWrapper"] { background-color: #FAF5EC !important; border: 1px solid #D3C3AB !important; border-radius: 14px !important; box-shadow: 0 4px 14px rgba(44, 34, 30, 0.04) !important; }
.stButton > button { border-radius: 10px !important; font-weight: 700 !important; font-size: 0.84rem !important; border: 1px solid #C4B196 !important; background-color: #FAF5EC !important; color: #261D19 !important; transition: all 0.18s ease !important; box-shadow: 0 2px 5px rgba(44, 34, 30, 0.04) !important; }
.stButton > button:hover { background-color: #EFE4D2 !important; border-color: #B84A27 !important; transform: translateY(-1px) !important; }
.stButton > button[kind="primary"] { background: linear-gradient(135deg, #C4532E 0%, #9E3B1B 100%) !important; color: #FFFDF9 !important; border: none !important; box-shadow: 0 4px 12px rgba(184, 74, 39, 0.28) !important; }
.stButton > button[kind="primary"]:hover { background: linear-gradient(135deg, #D25C36 0%, #AE4220 100%) !important; }
@keyframes pulseRing { 0% { transform: scale(0.92); box-shadow: 0 0 0 0 rgba(46, 204, 113, 0.7); } 70% { transform: scale(1); box-shadow: 0 0 0 8px rgba(46, 204, 113, 0); } 100% { transform: scale(0.92); box-shadow: 0 0 0 0 rgba(46, 204, 113, 0); } }
.live-dot { display: inline-block; width: 10px; height: 10px; border-radius: 50%; background-color: #2ECC71; margin-right: 8px; animation: pulseRing 2s infinite; }
.sentinel-hero { background: linear-gradient(135deg, #2E201B 0%, #463129 60%, #5B3B2E 100%); border: 1px solid #755648; border-radius: 16px; padding: 1.35rem 1.75rem; margin-bottom: 1.15rem; box-shadow: 0 10px 26px rgba(38, 29, 25, 0.14); display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 1rem; }
.sentinel-hero-title { font-size: 1.6rem; font-weight: 800; color: #FFFBF4; letter-spacing: -0.02em; margin: 0; }.sentinel-hero-sub { font-size: 0.88rem; color: #E7D6C1; margin-top: 0.25rem; }
.live-pill { background: rgba(255, 251, 244, 0.1); border: 1px solid rgba(255, 251, 244, 0.22); color: #FFFBF4; padding: 0.42rem 0.9rem; border-radius: 999px; font-family: 'JetBrains Mono', monospace; font-size: 0.76rem; font-weight: 600; display: inline-flex; align-items: center; }
.kpi-card { background: linear-gradient(180deg, #FCF8F2 0%, #F5EDE0 100%); border: 1px solid #D1C0A6; border-top: 3px solid #B84A27; border-radius: 14px; padding: 1.05rem 1.2rem; box-shadow: 0 4px 12px rgba(44, 34, 30, 0.04); transition: transform 0.18s ease, box-shadow 0.18s ease; }.kpi-card:hover { transform: translateY(-2px); box-shadow: 0 8px 18px rgba(44, 34, 30, 0.08); }.kpi-card.healthy-accent { border-top-color: #1F7A54; }.kpi-card.warn-accent { border-top-color: #D97706; }.kpi-card.info-accent { border-top-color: #25637A; }
.kpi-label { font-size: 0.72rem; font-weight: 800; text-transform: uppercase; letter-spacing: 0.06em; color: #635349; margin-bottom: 0.35rem; }.kpi-value { font-size: 1.48rem; font-weight: 800; color: #261D19; letter-spacing: -0.02em; }.kpi-sub { font-size: 0.76rem; font-weight: 600; color: #5C4D43; margin-top: 0.35rem; }
.agent-strip { display: grid; grid-template-columns: repeat(4, 1fr); gap: 0.75rem; margin-bottom: 1rem; }@media (max-width: 900px) { .agent-strip { grid-template-columns: repeat(2, 1fr); } }
.agent-node { background-color: #FAF5EC; border: 1px solid #D3C3AB; border-radius: 12px; padding: 0.75rem 0.95rem; display: flex; align-items: center; gap: 0.7rem; }.agent-badge { background: #3A2A24; color: #FFFBF4; font-family: 'JetBrains Mono', monospace; font-size: 0.72rem; font-weight: 700; padding: 0.28rem 0.55rem; border-radius: 8px; white-space: nowrap; }.agent-title { font-size: 0.83rem; font-weight: 800; color: #261D19; }.agent-desc { font-size: 0.72rem; color: #5E4E44; }
.topo-card { background: #FAF5EC; border: 1px solid #D1C0A6; border-left: 4px solid #1F7A54; border-radius: 12px; padding: 0.8rem 1rem; margin-bottom: 0.5rem; }.topo-card.degraded { border-left-color: #C43E1C; background: #FDF2EE; }.topo-header { display: flex; justify-content: space-between; align-items: center; font-weight: 800; font-size: 0.88rem; }.lat-pill { font-family: 'JetBrains Mono', monospace; font-size: 0.72rem; font-weight: 700; background: #EFE4D2; color: #261D19; padding: 0.15rem 0.5rem; border-radius: 6px; }
.service-chip { background-color: #FAF5EC; border: 1px solid #C9B79C; border-left: 4px solid #25637A; border-radius: 10px; padding: 0.55rem 0.75rem; margin-bottom: 0.45rem; }.service-chip.down { border-left-color: #C43E1C; }
.stTabs [data-baseweb="tab-list"] { gap: 8px; background-color: #E7DBC9; padding: 6px; border-radius: 12px; border: 1px solid #C9B79C; }.stTabs [data-baseweb="tab"] { border-radius: 8px !important; font-weight: 700 !important; color: #4A3C35 !important; padding: 6px 16px !important; }.stTabs [aria-selected="true"] { background-color: #FAF5EC !important; color: #B84A27 !important; box-shadow: 0 2px 6px rgba(44, 34, 30, 0.08) !important; }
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
        st.success("🟢 Zero-Touch Autonomous Mode")
    else:
        st.warning("🟡 Human Approval Gate Active")

    cpu_now = psutil.cpu_percent(interval=0.1)
    ram_now = psutil.virtual_memory().percent
    st.caption(f"🖥️ Node CPU: **{cpu_now:.1f}%** • RAM: **{ram_now:.1f}%**")

    st.divider()

    st.markdown("#### 🔗 Monitored Endpoints")
    for t in targets:
        c_name, c_del = st.columns([4, 1])
        safe_name = html.escape(str(t["name"]))
        safe_url = html.escape(str(t["url"]))
        dep_txt = f"↳ Depends on: {html.escape(str(t['depends_on']))}" if t.get("depends_on") else "↳ Tier-0 Core Service"
        is_ok = t.get("status", "HEALTHY") == "HEALTHY"
        dot = "🟢" if is_ok else "🔴"
        chip_cls = "service-chip" if is_ok else "service-chip down"
        lat_val = t.get("last_latency_ms", 0.0)
        c_name.markdown(
            f"""
            <div class="{chip_cls}">
                <div style="font-weight:700; font-size:0.83rem;">{dot} {safe_name} <span style="float:right; font-family:'JetBrains Mono',monospace; font-size:0.7rem;">{lat_val}ms</span></div>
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

    add_url = st.text_input("Watch New Cloud Endpoint", placeholder="https://httpstat.us/503")
    if st.button("➕ Add Target Node", use_container_width=True):
        raw = add_url.strip().strip("[]()\"' ")
        if raw:
            clean_url = raw if raw.startswith(("http://", "https://")) else f"https://{raw}"
            auto_name = urlparse(clean_url).netloc or clean_url
            db.add_target(auto_name, clean_url, "Payment Gateway API")
            st.cache_data.clear()
            st.rerun()

    st.divider()

    st.markdown("#### 💥 Chaos Fault Injector")
    chaos_buttons = [
        ("🔮 Predictive Latency Drift", "predictive_drift", "Gradual latency creep injected — watch Z-Score climb!"),
        ("💾 Memory Leak (HTTP 500)", "memory_leak", "Heap exhaustion injected!"),
        ("🗄️ Exhaust DB Pool (HTTP 503)", "db_pool", "Postgres connection pool exhausted!"),
        ("🔁 Stubborn Crash (Fallback)", "stubborn_crash", "Corrupted worker injected (tests fallback escalation)!"),
        ("🌐 Rate-Limit Storm (HTTP 429)", "rate_limit", "429 gateway storm triggered!"),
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
    if st.button("🧹 Reset Telemetry & Logs", use_container_width=True):
        db.clear_incidents()
        db.update_config({"pending_incident": None, "status": "HEALTHY", "approved_fix": False})
        try:
            requests.post(f"{LOCAL_CHAOS_BASE}/recover?strategy=hard_reset", timeout=2)
        except Exception:
            pass
        st.cache_data.clear()
        st.rerun()

# --- HERO BANNER & 4-AGENT ARCHITECTURE STRIP ---
st.markdown(
    f"""
    <div class="sentinel-hero">
        <div>
            <div class="sentinel-hero-title">🛡️ Project Sentinel — Autonomous AIOps Command Center</div>
            <div class="sentinel-hero-sub">Predictive Z-Score Telemetry • Dependency-Aware RCA • Permission-Gated Remediation • Closed-Loop Verification</div>
        </div>
        <div class="live-pill">
            <span class="live-dot"></span>TELEMETRY STREAM ACTIVE • 2s POLL
        </div>
    </div>
    <div class="agent-strip">
        <div class="agent-node">
            <span class="agent-badge">AGENT 1</span>
            <div>
                <div class="agent-title">Observer</div>
                <div class="agent-desc">HTTP, TLS & Z-Score drift</div>
            </div>
        </div>
        <div class="agent-node">
            <span class="agent-badge">AGENT 2</span>
            <div>
                <div class="agent-title">Investigator</div>
                <div class="agent-desc">{GEMINI_MODEL} + Topology RCA</div>
            </div>
        </div>
        <div class="agent-node">
            <span class="agent-badge">AGENT 3</span>
            <div>
                <div class="agent-title">Remediator</div>
                <div class="agent-desc">Policy & Human-Gate fix</div>
            </div>
        </div>
        <div class="agent-node">
            <span class="agent-badge">AGENT 4</span>
            <div>
                <div class="agent-title">Verifier</div>
                <div class="agent-desc">Post-check + Fallback reset</div>
            </div>
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)


# --- LIVE TELEMETRY, TOPOLOGY, CHARTS & INCIDENT TIMELINE ---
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
        kpi1_cls = "kpi-card healthy-accent"
    elif status == "AWAITING_APPROVAL":
        status_text = "🟡 APPROVAL GATE"
        kpi1_cls = "kpi-card warn-accent"
    else:
        status_text = "🔴 INCIDENT ACTIVE"
        kpi1_cls = "kpi-card"

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.markdown(
            f"""
            <div class="{kpi1_cls}">
                <div class="kpi-label">Fleet Health Status</div>
                <div class="kpi-value">{status_text}</div>
                <div class="kpi-sub">{len(live_targets)} Active Service Nodes</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col2:
        mttr_val = f"⚡ {avg_mttr}s" if incidents else "Standby"
        st.markdown(
            f"""
            <div class="kpi-card info-accent">
                <div class="kpi-label">Verified Mean Time to Recover</div>
                <div class="kpi-value">{mttr_val}</div>
                <div class="kpi-sub">Closed-Loop SLA Target &lt; 10s</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col3:
        latest_z = metrics_hist[-1]["anomaly_score"] if metrics_hist else 0.0
        st.markdown(
            f"""
            <div class="kpi-card">
                <div class="kpi-label">Live Anomaly Z-Score</div>
                <div class="kpi-value">📊 {latest_z}σ</div>
                <div class="kpi-sub">Predictive Trigger &gt; 3.2σ</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col4:
        st.markdown(
            f"""
            <div class="kpi-card healthy-accent">
                <div class="kpi-label">Self-Healed Incidents</div>
                <div class="kpi-value">✅ {len(incidents)} Verified</div>
                <div class="kpi-sub">100% Immutable Audit Trail</div>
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

    # Live Service Node Cards
    node_cols = st.columns(min(4, max(1, len(live_targets))))
    for idx, node in enumerate(live_targets):
        with node_cols[idx % len(node_cols)]:
            is_healthy = node.get("status", "HEALTHY") == "HEALTHY"
            card_cls = "topo-card" if is_healthy else "topo-card degraded"
            badge = "🟢 ONLINE" if is_healthy else "🔴 DEGRADED"
            dep_info = f"Upstream: {html.escape(str(node['depends_on']))}" if node.get("depends_on") else "Root Infrastructure"
            st.markdown(
                f"""
                <div class="{card_cls}">
                    <div class="topo-header">
                        <span>{html.escape(str(node['name']))}</span>
                        <span class="lat-pill">{node.get('last_latency_ms', 0.0)} ms</span>
                    </div>
                    <div style="font-size:0.75rem; margin-top:0.3rem; color:#574940;">{badge} • {dep_info}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    if metrics_hist:
        chart_c1, chart_c2 = st.columns(2)
        df_m = pd.DataFrame(metrics_hist)
        with chart_c1:
            with st.container(border=True):
                st.markdown("**📈 Real-Time Service Latency (ms)**")
                piv_lat = df_m.pivot_table(index="timestamp", columns="service", values="latency_ms", aggfunc="last")
                st.line_chart(piv_lat, height=200)
        with chart_c2:
            with st.container(border=True):
                st.markdown("**🧠 Predictive Anomaly Z-Score & Host CPU %**")
                piv_anom = df_m.groupby("timestamp")[["anomaly_score", "cpu_pct"]].last()
                st.line_chart(piv_anom, height=200)

    st.subheader("📋 Verified Incident Timeline & Multi-Agent Post-Mortems")

    if not incidents:
        st.info("All services nominal. Trigger any fault scenario in the left **Chaos Fault Injector** to observe real-time detection, Gemini root-cause analysis, automated recovery, and post-check verification.")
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

st.write("")

# --- TABBED WORKSPACE FOR DEVSECOPS AUDITOR & SRE COPILOT ---
tab_sec, tab_chat = st.tabs([
    "🔐 DevSecOps Vulnerability & Configuration Auditor",
    "💬 Autonomous SRE Copilot",
])

with tab_sec:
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

with tab_chat:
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

    chat_box = st.container(height=260)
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



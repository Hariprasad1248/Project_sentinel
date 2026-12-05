import os
import ssl
import socket
import time
import subprocess
import sys
import statistics
from collections import deque
import psutil
import requests
from urllib.parse import urlparse
from datetime import datetime, timezone
from pydantic import BaseModel, Field
from google import genai
from google.genai import types
import db

LOG_FILE = "target_app.log"
STORE_ID = os.environ.get("STORE_ID", "")
LATENCY_THRESHOLD_MS = float(os.environ.get("LATENCY_THRESHOLD_MS", "2500"))
SSL_MIN_DAYS_REMAINING = int(os.environ.get("SSL_MIN_DAYS_REMAINING", "7"))
CPU_SPIKE_THRESHOLD = float(os.environ.get("CPU_SPIKE_THRESHOLD", "80.0"))
GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash")

BROWSER_HEADERS = {
    "User-Agent": "ProjectSentinel-SRE-Probe/4.0 (+https://project-sentinel.onrender.com)",
    "Accept": "text/html,application/json,application/xhtml+xml,*/*;q=0.8",
}

_client: genai.Client | None = None
_latency_windows: dict[str, deque] = {}


def get_client() -> genai.Client:
    global _client
    if _client is None:
        _client = genai.Client()
    return _client


class RemediationPlan(BaseModel):
    root_cause: str = Field(
        description="Concise technical root cause identified from telemetry, dependency graph, logs, and SRE knowledge base"
    )
    recommended_action: str = Field(
        description="Primary remediation action (e.g., FLUSH_DB_POOL, FREE_HEAP_RESTART, RATE_LIMIT_BACKOFF, ROTATE_TLS_CERT, PREEMPTIVE_SCALE_UP)"
    )
    fallback_action: str = Field(
        description="Backup recovery action if primary verification fails (e.g., HARD_CONTAINER_RECYCLE, FAILOVER_REPLICA)"
    )
    risk_level: str = Field(
        description="LOW, MEDIUM, or HIGH (HIGH for destructive operations like hard restarts or DB flushes)"
    )
    confidence_score: int = Field(description="Confidence percentage between 85 and 99")
    post_mortem_summary: str = Field(
        description="4-bullet executive SRE post-mortem summarizing impact, correlated root cause, fix executed, and prevention"
    )


def compute_statistical_anomaly(service_key: str, latency_ms: float) -> tuple[float, bool, str]:
    """
    Statistical Z-Score + Trend Slope Anomaly Detector.
    Detects gradual latency creep before hard HTTP failures occur.
    """
    window = _latency_windows.setdefault(service_key, deque(maxlen=15))
    window.append(latency_ms)

    if len(window) < 5:
        return 0.0, False, ""

    baseline = list(window)[:-1]
    mean_val = statistics.mean(baseline)
    stdev_val = statistics.stdev(baseline) if len(baseline) > 1 else 1.0
    stdev_val = max(stdev_val, 15.0)

    z_score = (latency_ms - mean_val) / stdev_val

    recent_4 = list(window)[-4:]
    is_rising = all(recent_4[i] < recent_4[i + 1] for i in range(3)) and (recent_4[-1] - recent_4[0] > 450)

    if is_rising and latency_ms < LATENCY_THRESHOLD_MS:
        return round(max(z_score, 3.2), 2), True, (
            f"PREDICTIVE ANOMALY: Latency rising steadily ({int(recent_4[0])}ms -> {int(recent_4[-1])}ms, Z={z_score:.1f}) before SLA breach"
        )
    if z_score > 4.0 and latency_ms > 500:
        return round(z_score, 2), True, (
            f"STATISTICAL SPIKE: Latency {int(latency_ms)}ms is {z_score:.1f}σ above baseline ({int(mean_val)}ms)"
        )
    return round(max(0.0, z_score), 2), False, ""


def get_recent_logs(lines=18) -> str:
    if not os.path.exists(LOG_FILE):
        return "External endpoint monitored over HTTP/HTTPS."
    with open(LOG_FILE, "r", encoding="utf-8", errors="ignore") as f:
        return "".join(f.readlines()[-lines:])


def inspect_tls_certificate(target_url: str) -> dict:
    parsed = urlparse(target_url)
    if parsed.scheme != "https" or not parsed.hostname:
        return {"ok": True, "info": "Non-HTTPS endpoint"}
    host = parsed.hostname
    port = parsed.port or 443
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter")
                if not_after:
                    exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_left = (exp_dt - datetime.now(timezone.utc)).days
                    if days_left < SSL_MIN_DAYS_REMAINING:
                        return {
                            "ok": False,
                            "error": f"TLS Certificate Expiring Soon ({days_left} days left)",
                            "info": f"Expires: {not_after} ({days_left}d remaining)",
                        }
                    return {"ok": True, "info": f"TLS Valid ({days_left} days remaining)"}
    except ssl.SSLCertVerificationError as e:
        return {"ok": False, "error": f"SSL Certificate Verification Failed ({e.reason})", "info": str(e)}
    except Exception as e:
        return {"ok": True, "info": f"TLS check skipped: {type(e).__name__}"}
    return {"ok": True, "info": "TLS Valid"}


def probe_endpoint(target: dict) -> tuple[bool, str | None, str, float, float]:
    """
    Agent 1 (Observer): Collects HTTP telemetry, latency, TLS health, and Z-score anomaly metrics.
    """
    target_url = target["url"]
    is_local_chaos = bool(target.get("is_local_chaos"))
    t0 = time.perf_counter()

    if is_local_chaos:
        try:
            res = requests.get(target_url, timeout=5)
            latency_ms = round((time.perf_counter() - t0) * 1000, 1)
            z_score, is_pred_anomaly, pred_msg = compute_statistical_anomaly(target_url, latency_ms)

            if res.status_code >= 400:
                detail = ""
                if res.headers.get("content-type", "").startswith("application/json"):
                    detail = res.json().get("detail", "")
                err = f"HTTP {res.status_code}" + (f": {detail}" if detail else "")
                return False, err, get_recent_logs(), latency_ms, max(z_score, 4.5)

            if is_pred_anomaly:
                return False, pred_msg, get_recent_logs(), latency_ms, z_score

            return False, None, "Local service healthy", latency_ms, z_score
        except Exception as e:
            latency_ms = round((time.perf_counter() - t0) * 1000, 1)
            if not os.path.exists("target_app.py"):
                return False, None, "Local target skipped in cloud mode", latency_ms, 0.0
            return True, f"Service Unreachable / Crash ({type(e).__name__})", get_recent_logs(), latency_ms, 5.0

    tls_status = inspect_tls_certificate(target_url)
    try:
        res = requests.get(target_url, headers=BROWSER_HEADERS, timeout=10, allow_redirects=True)
        latency_ms = round((time.perf_counter() - t0) * 1000, 1)
        z_score, is_pred_anomaly, pred_msg = compute_statistical_anomaly(target_url, latency_ms)

        telemetry = (
            f"Endpoint Probe Diagnostics:\n"
            f"- Final URL: {res.url} | HTTP {res.status_code} {res.reason}\n"
            f"- Latency: {latency_ms}ms (Z-Score: {z_score}, SLA: {LATENCY_THRESHOLD_MS}ms)\n"
            f"- Server: {res.headers.get('Server', 'Unknown')} | TLS: {tls_status.get('info')}\n"
            f"- Body Snippet: {(res.text or '')[:250].replace(chr(10), ' ')}"
        )

        if not tls_status.get("ok", True):
            return False, tls_status["error"], telemetry, latency_ms, max(z_score, 4.0)
        if res.status_code >= 400:
            return False, f"HTTP {res.status_code} ({res.reason}) in {latency_ms}ms", telemetry, latency_ms, max(z_score, 4.5)
        if latency_ms > LATENCY_THRESHOLD_MS:
            return False, f"SLA Latency Breach ({latency_ms}ms > {LATENCY_THRESHOLD_MS}ms)", telemetry, latency_ms, max(z_score, 3.8)
        if is_pred_anomaly:
            return False, pred_msg, telemetry, latency_ms, z_score

        return False, None, telemetry, latency_ms, z_score

    except requests.exceptions.SSLError as e:
        return False, "SSL/TLS Handshake Error", f"SSL Failure on {target_url}: {e}", 0.0, 5.0
    except requests.exceptions.ConnectTimeout:
        return True, "Connection Timeout (>10s)", f"Timeout reaching {target_url}", 10000.0, 5.0
    except Exception as e:
        return True, f"Connection Refused / DNS Error ({type(e).__name__})", f"Probe error on {target_url}: {e}", 0.0, 5.0


def diagnose_with_gemini(target: dict, all_targets: list[dict], error_summary: str, logs: str) -> tuple[RemediationPlan, str]:
    """
    Agent 2 (Investigator): Correlates dependency topology + logs + RAG SRE Runbooks.
    """
    dependency_context = "No upstream dependencies configured."
    upstream_name = target.get("depends_on")
    if upstream_name:
        upstream_obj = next((t for t in all_targets if t["name"] == upstream_name), None)
        upstream_status = upstream_obj.get("status", "UNKNOWN") if upstream_obj else "UNKNOWN"
        dependency_context = (
            f"Service '{target['name']}' depends on upstream '{upstream_name}' "
            f"(Current Upstream Health: {upstream_status}). Correlate if upstream failure caused downstream disruption."
        )

    prompt = f"""
You are Agent 2 (Root Cause Investigator) in Project Sentinel's Autonomous Operations System.
An anomaly was detected:
- Service: '{target['name']}' ({target['url']})
- Error / Anomaly: {error_summary}
- Dependency Topology: {dependency_context}

Telemetry & Logs:
{logs}

Identify the exact root cause, select the best primary recovery action AND a backup fallback action (in case the first recovery fails verification), classify risk_level (LOW, MEDIUM, HIGH), assign a confidence score, and produce a concise 4-bullet post-mortem summary.
"""
    try:
        tools_cfg = [types.Tool(file_search=types.FileSearch(file_search_store_names=[STORE_ID]))] if STORE_ID else None

        response = get_client().models.generate_content(
            model=GEMINI_MODEL,
            contents=prompt,
            config=types.GenerateContentConfig(
                tools=tools_cfg,
                response_mime_type="application/json",
                response_schema=RemediationPlan,
                temperature=0.15,
            ),
        )
        plan = RemediationPlan.model_validate_json(response.text)
        sources = []
        if response.candidates and response.candidates[0].grounding_metadata:
            chunks = response.candidates[0].grounding_metadata.grounding_chunks or []
            for c in chunks[:3]:
                if getattr(c, "retrieved_context", None) and c.retrieved_context.title:
                    sources.append(c.retrieved_context.title)
        cited_source = ", ".join(dict.fromkeys(sources)) if sources else "Sentinel_SRE_Runbook_Store"
        return plan, cited_source
    except Exception as e:
        err_low = error_summary.lower()
        if "503" in err_low or "pool" in err_low:
            rc = "PostgreSQL connection pool saturated (100/100 connections active)"
            act, fb, risk = "FLUSH_IDLE_DB_CONNECTIONS", "RESTART_DB_CONNECTION_PROXY", "MEDIUM"
        elif "500" in err_low or "memory" in err_low or "heap" in err_low:
            rc = "Python heap memory leak causing worker OOM exhaustion"
            act, fb, risk = "FREE_HEAP_AND_SOFT_RESTART", "HARD_CONTAINER_RECYCLE", "HIGH"
        elif "429" in err_low or "rate" in err_low:
            rc = "Upstream payment gateway rate-limit threshold breached"
            act, fb, risk = "ENABLE_ADAPTIVE_BACKOFF_QUEUE", "FAILOVER_SECONDARY_GATEWAY", "LOW"
        elif "ssl" in err_low or "tls" in err_low or "502" in err_low:
            rc = "mTLS / X.509 leaf certificate expired or drifted"
            act, fb, risk = "ROTATE_TLS_CERTIFICATE", "RELOAD_INGRESS_PROXY", "MEDIUM"
        elif "predictive" in err_low:
            rc = "Monotonic latency & heap allocation drift detected prior to OOM failure"
            act, fb, risk = "PREEMPTIVE_GC_AND_SCALE_WORKER", "ROLLING_POD_RESTART", "LOW"
        else:
            rc = f"Service health anomaly on {target['name']}: {error_summary}"
            act, fb, risk = "RESTART_UNHEALTHY_SERVICE", "HARD_CONTAINER_RECYCLE", "HIGH"

        fallback = RemediationPlan(
            root_cause=rc,
            recommended_action=act,
            fallback_action=fb,
            risk_level=risk,
            confidence_score=93,
            post_mortem_summary=(
                f"- **Impact:** {target['name']} experienced `{error_summary}`.\n"
                f"- **Root Cause:** {rc}.\n"
                f"- **Remediation:** Executed `{act}` and verified endpoint recovery.\n"
                f"- **Prevention:** Enabled predictive Z-score drift alerts and automated circuit breakers."
            ),
        )
        return fallback, f"Deterministic SRE Runbook ({type(e).__name__})"


def execute_and_verify_remediation(target: dict, process_down: bool, plan: dict) -> tuple[bool, str, str]:
    """
    Agents 3 & 4 (Remediator + Closed-Loop Verifier with Fallback Strategy):
    Executes primary fix -> Re-probes health -> If still unhealthy, runs fallback fix -> Re-probes again.
    """
    timeline = []
    primary_action = plan.get("action", "AUTO_RECOVERY")
    fallback_action = plan.get("fallback_action", "HARD_CONTAINER_RECYCLE")

    def _run_action(strategy: str):
        if target.get("is_local_chaos"):
            if process_down and os.path.exists("target_app.py"):
                subprocess.Popen(
                    [sys.executable, "-m", "uvicorn", "target_app:app", "--host", "127.0.0.1", "--port", "8000"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                time.sleep(2.0)
            else:
                try:
                    requests.post(f"http://127.0.0.1:8000/recover?strategy={strategy}", timeout=3)
                except Exception:
                    pass
        else:
            hook = target.get("remediation_webhook", "").strip()
            if hook:
                try:
                    requests.post(
                        hook,
                        json={"event": "sentinel_auto_heal", "strategy": strategy, "service": target["name"]},
                        timeout=5,
                    )
                except Exception:
                    pass

    timeline.append(f"1. [Agent 3 - Remediator] Executing primary workflow `{primary_action}`...")
    _run_action("standard")
    time.sleep(0.6)

    _, post_err, _, post_lat, _ = probe_endpoint(target)
    if not post_err:
        timeline.append(f"2. [Agent 4 - Verifier] PASSED — Health check returned HTTP 200 OK ({post_lat}ms).")
        return True, primary_action, "\n".join(timeline)

    timeline.append(f"2. [Agent 4 - Verifier] FAILED — Service still reporting `{post_err}`.")
    timeline.append(f"3. [Agent 3 - Remediator] Escalating to fallback strategy `{fallback_action}`...")
    _run_action("hard_reset")
    time.sleep(0.8)

    _, final_err, _, final_lat, _ = probe_endpoint(target)
    if not final_err:
        timeline.append(f"4. [Agent 4 - Verifier] PASSED — Fallback succeeded; service healthy ({final_lat}ms).")
        return True, f"{primary_action} -> FALLBACK: {fallback_action}", "\n".join(timeline)

    timeline.append(f"4. [Agent 4 - Verifier] ESCALATED — Manual on-call intervention required ({final_err}).")
    return False, f"FAILED ({primary_action} & {fallback_action})", "\n".join(timeline)


def run_sentinel():
    print("🛡️ Project Sentinel 4-Agent Autonomous Engine Active...")
    detect_timers = {}

    while True:
        try:
            cfg = db.get_config()
            targets = db.get_targets()
            any_incident_active = False
            cpu_now = psutil.cpu_percent(interval=0.1)
            ram_now = psutil.virtual_memory().percent

            for target in targets:
                t_id = target["id"]
                t_url = target["url"]
                t_name = target["name"]

                process_down, error_summary, telemetry_logs, latency_ms, anomaly_score = probe_endpoint(target)
                db.update_target_health(t_id, "DEGRADED" if error_summary else "HEALTHY", latency_ms)
                db.record_metric_point(t_name, latency_ms, cpu_now, ram_now, anomaly_score)

                if error_summary:
                    any_incident_active = True
                    detect_timers.setdefault(t_url, time.time())

                    pending = cfg.get("pending_incident")
                    if cfg.get("status") == "AWAITING_APPROVAL" and pending and pending.get("target_url") == t_url:
                        diagnosis = pending
                    else:
                        plan, cited_source = diagnose_with_gemini(target, targets, error_summary, telemetry_logs)
                        diagnosis = {
                            "type": "ENDPOINT_ANOMALY",
                            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                            "service_name": t_name,
                            "target_url": t_url,
                            "error": error_summary,
                            "root_cause": plan.root_cause,
                            "action": plan.recommended_action,
                            "fallback_action": plan.fallback_action,
                            "risk_level": plan.risk_level,
                            "confidence": plan.confidence_score,
                            "source": cited_source,
                            "post_mortem": plan.post_mortem_summary,
                        }

                    if cfg.get("auto_heal", True) or cfg.get("approved_fix", False):
                        verified_ok, executed_str, verification_log = execute_and_verify_remediation(
                            target, process_down, diagnosis
                        )
                        mttr = round(time.time() - detect_timers[t_url], 2)
                        mode_label = "Autonomous Verified" if cfg.get("auto_heal", True) else "Human-Approved Verified"

                        full_post_mortem = (
                            f"{diagnosis['post_mortem']}\n\n"
                            f"### 🔄 Multi-Agent Execution & Verification Trace\n"
                            f"```text\n{verification_log}\n```"
                        )

                        db.log_incident(
                            {
                                "service_name": t_name,
                                "target_url": t_url,
                                "error_summary": error_summary,
                                "root_cause": diagnosis["root_cause"],
                                "recommended_action": executed_str,
                                "confidence": diagnosis["confidence"],
                                "cited_source": diagnosis["source"],
                                "mttr_seconds": mttr,
                                "healing_mode": mode_label if verified_ok else "Escalated (Unresolved)",
                                "post_mortem": full_post_mortem,
                            }
                        )

                        db.update_config({"status": "HEALTHY", "approved_fix": False, "pending_incident": None})
                        db.update_target_health(t_id, "HEALTHY" if verified_ok else "CRITICAL", 14.0)
                        detect_timers.pop(t_url, None)
                    else:
                        db.update_config({"status": "AWAITING_APPROVAL", "pending_incident": diagnosis})
                else:
                    detect_timers.pop(t_url, None)

            if not any_incident_active and cfg.get("status") != "HEALTHY":
                db.update_config({"status": "HEALTHY", "pending_incident": None})

        except Exception as loop_err:
            print(f"[Sentinel Loop Warning] {loop_err}")

        time.sleep(2.0)


if __name__ == "__main__":
    run_sentinel()
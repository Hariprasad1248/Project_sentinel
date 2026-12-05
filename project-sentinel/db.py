import os
import threading
from datetime import datetime, timezone
from supabase import create_client, Client

_raw_url = os.environ.get("SUPABASE_URL", "").strip().rstrip("/")
if _raw_url.endswith("/rest/v1"):
    _raw_url = _raw_url[: -len("/rest/v1")]

SUPABASE_URL = _raw_url
SUPABASE_KEY = os.environ.get("SUPABASE_KEY", "").strip()

_client: Client | None = None
_lock = threading.Lock()

# Thread-safe local state fallback (guarantees 100% uptime even without cloud DB credentials)
_LOCAL_STATE = {
    "config": {
        "id": 1,
        "status": "HEALTHY",
        "auto_heal": True,
        "approved_fix": False,
        "webhook_url": "",
        "pending_incident": None,
    },
    "targets": [
        {
            "id": 1,
            "name": "Payment Gateway API",
            "url": "http://127.0.0.1:8000/health",
            "depends_on": "Postgres Primary DB",
            "is_local_chaos": True,
            "remediation_webhook": "",
            "status": "HEALTHY",
            "last_latency_ms": 14.0,
        },
        {
            "id": 2,
            "name": "Postgres Primary DB",
            "url": "http://127.0.0.1:8000/db-health",
            "depends_on": None,
            "is_local_chaos": True,
            "remediation_webhook": "",
            "status": "HEALTHY",
            "last_latency_ms": 6.0,
        },
    ],
    "incidents": [],
    "metrics_history": [],
}


def get_db() -> Client | None:
    global _client
    if _client is None and SUPABASE_URL and SUPABASE_KEY:
        try:
            _client = create_client(SUPABASE_URL, SUPABASE_KEY)
        except Exception as e:
            print(f"[DB Warning] Supabase init failed, using local store: {e}")
    return _client


def get_config() -> dict:
    db = get_db()
    if db:
        try:
            res = db.table("sentinel_config").select("*").eq("id", 1).execute()
            if res.data:
                with _lock:
                    _LOCAL_STATE["config"].update(res.data[0])
                return res.data[0]
        except Exception as e:
            print(f"[DB Warning] get_config: {e}")
    with _lock:
        return dict(_LOCAL_STATE["config"])


def update_config(fields: dict):
    with _lock:
        _LOCAL_STATE["config"].update(fields)
    db = get_db()
    if db:
        try:
            db.table("sentinel_config").update(fields).eq("id", 1).execute()
        except Exception as e:
            print(f"[DB Warning] update_config: {e}")


def get_targets() -> list[dict]:
    db = get_db()
    if db:
        try:
            res = db.table("sentinel_targets").select("*").order("id").execute()
            if res.data:
                return res.data
        except Exception:
            pass
    with _lock:
        return [dict(t) for t in _LOCAL_STATE["targets"]]


def update_target_health(target_id: int, status: str, latency_ms: float):
    with _lock:
        for t in _LOCAL_STATE["targets"]:
            if t["id"] == target_id:
                t["status"] = status
                t["last_latency_ms"] = latency_ms


def add_target(name: str, url: str, depends_on: str = "", remediation_webhook: str = ""):
    with _lock:
        new_id = max([t["id"] for t in _LOCAL_STATE["targets"]], default=0) + 1
        _LOCAL_STATE["targets"].append(
            {
                "id": new_id,
                "name": name.strip(),
                "url": url.strip(),
                "depends_on": depends_on.strip() or None,
                "is_local_chaos": False,
                "remediation_webhook": remediation_webhook.strip(),
                "status": "HEALTHY",
                "last_latency_ms": 0.0,
            }
        )
    db = get_db()
    if db:
        try:
            db.table("sentinel_targets").upsert(
                {
                    "name": name.strip(),
                    "url": url.strip(),
                    "is_local_chaos": False,
                    "remediation_webhook": remediation_webhook.strip(),
                },
                on_conflict="url",
            ).execute()
        except Exception as e:
            print(f"[DB Warning] add_target: {e}")


def delete_target(target_id: int):
    with _lock:
        _LOCAL_STATE["targets"] = [t for t in _LOCAL_STATE["targets"] if t["id"] != target_id]
    db = get_db()
    if db:
        try:
            db.table("sentinel_targets").delete().eq("id", target_id).execute()
        except Exception as e:
            print(f"[DB Warning] delete_target: {e}")


def record_metric_point(service_name: str, latency_ms: float, cpu_pct: float, ram_pct: float, anomaly_score: float):
    point = {
        "timestamp": datetime.now(timezone.utc).strftime("%H:%M:%S"),
        "service": service_name,
        "latency_ms": round(latency_ms, 1),
        "cpu_pct": round(cpu_pct, 1),
        "ram_pct": round(ram_pct, 1),
        "anomaly_score": round(anomaly_score, 2),
    }
    with _lock:
        _LOCAL_STATE["metrics_history"].append(point)
        if len(_LOCAL_STATE["metrics_history"]) > 120:
            _LOCAL_STATE["metrics_history"] = _LOCAL_STATE["metrics_history"][-120:]


def get_metrics_history() -> list[dict]:
    with _lock:
        return list(_LOCAL_STATE["metrics_history"])


def log_incident(record: dict):
    record.setdefault("created_at", datetime.now(timezone.utc).isoformat())
    with _lock:
        record_copy = dict(record)
        record_copy["id"] = len(_LOCAL_STATE["incidents"]) + 1
        _LOCAL_STATE["incidents"].insert(0, record_copy)

    db = get_db()
    if db:
        try:
            db_payload = {
                k: v
                for k, v in record.items()
                if k
                in {
                    "service_name",
                    "target_url",
                    "error_summary",
                    "root_cause",
                    "recommended_action",
                    "confidence",
                    "cited_source",
                    "mttr_seconds",
                    "healing_mode",
                    "post_mortem",
                }
            }
            db.table("sentinel_incidents").insert(db_payload).execute()
        except Exception as e:
            print(f"[DB Warning] log_incident: {e}")


def get_incidents(limit: int = 25) -> list[dict]:
    with _lock:
        local_list = list(_LOCAL_STATE["incidents"])
    if local_list:
        return local_list[:limit]
    db = get_db()
    if db:
        try:
            res = db.table("sentinel_incidents").select("*").order("id", desc=True).limit(limit).execute()
            return res.data or []
        except Exception:
            pass
    return []


def clear_incidents():
    with _lock:
        _LOCAL_STATE["incidents"].clear()
    db = get_db()
    if db:
        try:
            db.table("sentinel_incidents").delete().gt("id", 0).execute()
        except Exception as e:
            print(f"[DB Warning] clear_incidents: {e}")
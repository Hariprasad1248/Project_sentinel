import logging
import time
from fastapi import FastAPI, HTTPException

logging.basicConfig(
    filename="target_app.log",
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)

app = FastAPI(title="Project Sentinel Target Microservices")

chaos_state = {
    "mode": "healthy",
    "drift_step": 0,
    "stubborn_attempts_left": 0,
}
memory_hog = []

SCENARIOS = {
    "memory_leak": {
        "status_code": 500,
        "log": "CRITICAL: Payment Service unresponsive - OutOfMemoryError: Python heap space exceeded (98.7% RAM)",
        "detail": "OutOfMemoryError: Python heap space exceeded",
    },
    "db_pool": {
        "status_code": 503,
        "log": "ERROR: psycopg2.OperationalError: FATAL: remaining connection slots are reserved for superuser",
        "detail": "DB Connection Pool Exhausted (100/100 active connections)",
    },
    "rate_limit": {
        "status_code": 429,
        "log": "ERROR: UpstreamGatewayTimeout: 429 Too Many Requests from stripe-payment-gateway",
        "detail": "Upstream API Rate-Limit Storm (429 Too Many Requests)",
    },
    "ssl_drift": {
        "status_code": 502,
        "log": "CRITICAL: SSLCertVerificationError: [SSL: CERTIFICATE_VERIFY_FAILED] certificate has expired",
        "detail": "TLS/SSL Certificate Expired on payment-auth-mtls",
    },
    "predictive_drift": {
        "status_code": 200,
        "log": "WARN: JVM/Python GC pause time rising; heap utilization at 84% and climbing +4%/sec",
        "detail": "Gradual latency and heap pressure drift",
    },
    "stubborn_crash": {
        "status_code": 500,
        "log": "CRITICAL: Corrupted worker state — standard soft restart failed; requires hard container recycle",
        "detail": "Corrupted Worker State (Requires Fallback Hard Reset)",
    },
}


@app.get("/")
def root_status():
    return {"service": "Payment & DB Microservice Cluster", "status": chaos_state["mode"]}


@app.get("/db-health")
def db_health_check():
    if chaos_state["mode"] == "db_pool":
        logging.error(SCENARIOS["db_pool"]["log"])
        raise HTTPException(status_code=503, detail=SCENARIOS["db_pool"]["detail"])
    return {"status": "healthy", "service": "postgres-primary-db", "active_connections": 18}


@app.get("/health")
def health_check():
    mode = chaos_state["mode"]

    if mode == "predictive_drift":
        chaos_state["drift_step"] += 1
        simulated_delay = min(3.2, 0.35 * chaos_state["drift_step"])
        time.sleep(simulated_delay)
        logging.warning(
            f"WARN: Latency creep detected ({int(simulated_delay * 1000)}ms) | Heap allocation climbing"
        )
        if chaos_state["drift_step"] >= 6:
            chaos_state["mode"] = "memory_leak"
        return {
            "status": "degraded",
            "service": "payment-api",
            "latency_ms": int(simulated_delay * 1000),
            "heap_pct": min(96, 65 + chaos_state["drift_step"] * 5),
        }

    if mode != "healthy":
        err = SCENARIOS.get(mode, SCENARIOS["memory_leak"])
        logging.error(err["log"])
        raise HTTPException(status_code=err["status_code"], detail=err["detail"])

    logging.info("INFO: Health check passed - latency 12ms")
    return {"status": "healthy", "service": "payment-api", "mode": "healthy"}


@app.post("/chaos/{mode}")
def trigger_chaos(mode: str):
    if mode not in SCENARIOS:
        raise HTTPException(status_code=400, detail=f"Unknown mode. Choose from: {list(SCENARIOS.keys())}")

    chaos_state["mode"] = mode
    chaos_state["drift_step"] = 0
    chaos_state["stubborn_attempts_left"] = 1 if mode == "stubborn_crash" else 0

    if mode == "memory_leak":
        memory_hog.extend(["X" * 1024 * 1024 for _ in range(50)])

    logging.warning(f"CHAOS INJECTED: {mode}")
    return {"status": "chaos_injected", "mode": mode}


@app.post("/simulate-failure")
def trigger_failure():
    return trigger_chaos("memory_leak")


@app.post("/recover")
def recover_service(strategy: str = "standard"):
    if chaos_state["stubborn_attempts_left"] > 0 and strategy == "standard":
        chaos_state["stubborn_attempts_left"] -= 1
        logging.error("RECOVERY FAILED: Standard soft-restart did not clear corrupted worker state!")
        return {"status": "recovery_failed", "reason": "Soft restart insufficient; fallback required"}

    chaos_state["mode"] = "healthy"
    chaos_state["drift_step"] = 0
    chaos_state["stubborn_attempts_left"] = 0
    memory_hog.clear()
    logging.info(f"RECOVERY VERIFIED: Service state restored to healthy via strategy='{strategy}'")
    return {"status": "recovered", "strategy": strategy, "mode": "healthy"}
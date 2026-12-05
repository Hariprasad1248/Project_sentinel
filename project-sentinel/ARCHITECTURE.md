# Project Sentinel — System Architecture & Technical Justification

## 1. Multi-Agent Autonomous Loop
1. **Observer Agent (`probe_endpoint` + `compute_statistical_anomaly`):** Collects HTTP status, TLS certificate expiration, host CPU/RAM, and computes rolling Z-scores and trend slopes to predict failures before SLA breaches.
2. **Investigator Agent (`diagnose_with_gemini`):** Correlates service dependency topology (`Payment Gateway API` -> `Postgres Primary DB`), raw logs, and Gemini File Search RAG runbooks using `gemini-2.5-flash` with strict Pydantic structured outputs.
3. **Remediator Agent (`execute_and_verify_remediation`):** Executes authorized recovery workflows with a Human-in-the-Loop approval gate (`auto_heal` toggle) for governance.
4. **Verifier Agent (Closed-Loop Post-Check):** Re-probes the target post-remediation. If health checks still fail, it escalates automatically to a secondary fallback strategy (`HARD_CONTAINER_RECYCLE`) and records an immutable audit post-mortem.

## 2. AI Safeguards & Output Evaluation
- **Structured Schema Enforcement:** Pydantic `RemediationPlan` prevents hallucinated command formats.
- **Deterministic Fallback:** If LLM inference fails or times out, deterministic SRE runbooks guarantee zero downtime in recovery.
- **SSRF & Process Protection:** Blocks private/loopback DNS resolution in external scans and whitelists OS-critical PIDs.

## 3. Cloud Deployment & Cost Optimization
- **Stateless Container + Managed State:** Packaged via Docker for Google Cloud Run / Render with Supabase PostgreSQL persistence, allowing scale-to-zero idle cost while maintaining persistent incident audit trails.
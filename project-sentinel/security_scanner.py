import csv
import io
import ipaddress
import os
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import urlparse
import requests
from pypdf import PdfReader
from pydantic import BaseModel, Field
from google import genai
from google.genai import types

STORE_ID = os.environ.get("STORE_ID", "")
GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash")

_client: genai.Client | None = None


def _get_client() -> genai.Client:
    global _client
    if _client is None:
        _client = genai.Client()
    return _client


class SecurityAuditReport(BaseModel):
    overall_severity: str = Field(description="CRITICAL, HIGH, MEDIUM, or LOW")
    risk_score: int = Field(description="Risk score from 0 (safe) to 100 (critical exposure)")
    executive_summary: str = Field(description="Concise 2-sentence summary of security posture and primary exposure")
    findings_breakdown: str = Field(
        description="Detailed bulleted findings with exact locations/headers/rows, exploit impact, and severity"
    )
    remediation_steps: str = Field(
        description="Actionable step-by-step hardening and remediation commands/configs"
    )


SECRET_PATTERNS = [
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google / Gemini API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("JWT Bearer Token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("Generic Secret/Password Assignment", re.compile(r"(?i)\b(password|passwd|secret|api_key|apikey|token|supabase_key)\b\s*[:=]\s*['\"]?[^\s,'\";]{8,}")),
]

INJECTION_PATTERNS = [
    ("SQL Injection Payload", re.compile(r"(?i)(\bUNION\s+SELECT\b|\bDROP\s+TABLE\b|\bOR\s+1\s*=\s*1\b|;--)")),
    ("Cross-Site Scripting (XSS)", re.compile(r"(?i)(<script\b|javascript:|onerror\s*=|onload\s*=)")),
    ("Path Traversal", re.compile(r"(\.\./\.\./|\.\.\\\.\.\\)")),
]

PII_PATTERNS = [
    ("Email Address", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("SSN Pattern", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("Payment Card Pattern", re.compile(r"\b(?:\d[ -]*?){13,16}\b")),
]

URL_EXTRACTOR = re.compile(r"https?://[^\s<>'\"()\[\]]+")


def _is_ssrf_blocked(hostname: str) -> tuple[bool, str]:
    if not hostname:
        return True, "Missing hostname"
    lower_h = hostname.lower()
    if lower_h in {"localhost", "127.0.0.1", "0.0.0.0", "::1"} or lower_h.endswith(".local"):
        return True, f"Blocked loopback/local host: {hostname}"
    try:
        infos = socket.getaddrinfo(hostname, None)
        for info in infos:
            ip_str = info[4][0]
            ip_obj = ipaddress.ip_address(ip_str)
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast:
                return True, f"Blocked non-public IP resolution ({ip_str}) for {hostname}"
    except Exception as e:
        return True, f"DNS resolution failed for {hostname}: {type(e).__name__}"
    return False, ""


def _synthesize_security_report(target_label: str, target_type: str, raw_findings: list[str], telemetry_summary: str) -> SecurityAuditReport:
    findings_text = "\n".join(f"- {item}" for item in raw_findings) if raw_findings else "- No deterministic vulnerabilities detected."
    prompt = f"""
You are Project Sentinel's Principal Application Security & SRE Vulnerability Auditor.
Analyze the deterministic scan results for {target_type} target '{target_label}':

Telemetry & Metadata:
{telemetry_summary}

Deterministic Findings ({len(raw_findings)} items):
{findings_text}

Produce a precise, advanced security vulnerability report:
1. Classify overall_severity (CRITICAL, HIGH, MEDIUM, or LOW) and assign an accurate risk_score (0-100).
2. Summarize the security posture clearly in executive_summary.
3. Detail every vulnerability, misconfiguration, or exposure with exact evidence in findings_breakdown.
4. Provide concrete, copy-pasteable hardening and remediation steps in remediation_steps.
"""
    try:
        tools_cfg = [types.Tool(file_search=types.FileSearch(file_search_store_names=[STORE_ID]))] if STORE_ID else None
        response = _get_client().models.generate_content(
            model=GEMINI_MODEL,
            contents=prompt,
            config=types.GenerateContentConfig(
                tools=tools_cfg,
                response_mime_type="application/json",
                response_schema=SecurityAuditReport,
                temperature=0.1,
            ),
        )
        return SecurityAuditReport.model_validate_json(response.text)
    except Exception:
        sev = "HIGH" if len(raw_findings) >= 3 else ("MEDIUM" if raw_findings else "LOW")
        score = min(95, 15 + len(raw_findings) * 18) if raw_findings else 10
        return SecurityAuditReport(
            overall_severity=sev,
            risk_score=score,
            executive_summary=f"Completed automated security audit on {target_label} ({target_type}) with {len(raw_findings)} finding(s).",
            findings_breakdown=findings_text,
            remediation_steps="- Enforce strict transport/input validation, rotate exposed credentials, and apply missing security headers.",
        )


def scan_https_vulnerabilities(raw_url: str) -> dict:
    clean = raw_url.strip()
    if clean.startswith("[") and "](" in clean and clean.endswith(")"):
        clean = clean.split("](", 1)[1][:-1].strip()
    clean = clean.strip("[]()\"' ")

    if not clean.startswith(("http://", "https://")):
        clean = "https://" + clean

    parsed = urlparse(clean)
    blocked, reason = _is_ssrf_blocked(parsed.hostname or "")
    if blocked:
        return {"ok": False, "error": f"SSRF Protection Triggered: {reason}"}

    findings = []
    if parsed.scheme != "https":
        findings.append("CRITICAL: Unencrypted HTTP transport used instead of HTTPS (cleartext traffic exposure).")

    tls_summary = "Not HTTPS"
    if parsed.scheme == "https" and parsed.hostname:
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((parsed.hostname, parsed.port or 443), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=parsed.hostname) as ssock:
                    cert = ssock.getpeercert()
                    tls_ver = ssock.version() or "Unknown TLS"
                    cipher = ssock.cipher()
                    not_after = cert.get("notAfter", "")
                    days_left = 999
                    if not_after:
                        exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        days_left = (exp_dt - datetime.now(timezone.utc)).days
                    tls_summary = f"{tls_ver} | Cipher: {cipher[0] if cipher else 'N/A'} | Expires in {days_left}d"
                    if tls_ver in {"TLSv1", "TLSv1.1", "SSLv3"}:
                        findings.append(f"HIGH: Deprecated protocol negotiated ({tls_ver}). Upgrade to TLS 1.2/1.3.")
                    if days_left < 14:
                        findings.append(f"HIGH: X.509 TLS certificate expires in {days_left} days ({not_after}).")
        except ssl.SSLCertVerificationError as e:
            tls_summary = f"Certificate Verification Failed: {e.reason}"
            findings.append(f"CRITICAL: Invalid/Untrusted SSL Certificate ({e.reason}).")
        except Exception as e:
            tls_summary = f"TLS Handshake Warning: {type(e).__name__}"
            findings.append(f"HIGH: TLS handshake inspection failed ({type(e).__name__}: {e}).")

    t0 = time.perf_counter()
    try:
        res = requests.get(
            clean,
            headers={"User-Agent": "ProjectSentinel-SecAudit/4.0"},
            timeout=8,
            allow_redirects=True,
        )
        latency_ms = round((time.perf_counter() - t0) * 1000, 1)
        hdrs = {k.lower(): v for k, v in res.headers.items()}

        required_headers = {
            "strict-transport-security": "HIGH: Missing Strict-Transport-Security (HSTS) header (vulnerable to SSL stripping).",
            "content-security-policy": "MEDIUM: Missing Content-Security-Policy (CSP) header (elevated XSS/injection surface).",
            "x-frame-options": "MEDIUM: Missing X-Frame-Options header (vulnerable to Clickjacking).",
            "x-content-type-options": "LOW: Missing X-Content-Type-Options: nosniff header (MIME-sniffing risk).",
            "referrer-policy": "LOW: Missing Referrer-Policy header (potential URL token leakage).",
            "permissions-policy": "LOW: Missing Permissions-Policy header (unrestricted browser feature access).",
        }
        for h_key, msg in required_headers.items():
            if h_key not in hdrs:
                findings.append(msg)

        if hdrs.get("access-control-allow-origin") == "*":
            findings.append("MEDIUM: Wildcard CORS policy (Access-Control-Allow-Origin: *) exposes API responses cross-origin.")

        for leak_hdr in ("server", "x-powered-by", "x-aspnet-version"):
            if leak_hdr in hdrs and any(ch.isdigit() for ch in hdrs[leak_hdr]):
                findings.append(f"LOW: Technology banner disclosure via '{leak_hdr}: {hdrs[leak_hdr]}'.")

        set_cookie = res.headers.get("Set-Cookie", "")
        if set_cookie:
            sc_lower = set_cookie.lower()
            if "secure" not in sc_lower:
                findings.append("HIGH: Set-Cookie issued without 'Secure' flag.")
            if "httponly" not in sc_lower:
                findings.append("MEDIUM: Set-Cookie issued without 'HttpOnly' flag (accessible via document.cookie).")

        body_sample = (res.text or "")[:15000]
        for label, pat in SECRET_PATTERNS:
            if pat.search(body_sample):
                findings.append(f"CRITICAL: Potential {label} exposed in HTTP response body!")

        telemetry = (
            f"Final URL: {res.url} | HTTP {res.status_code} | Latency: {latency_ms}ms | "
            f"TLS: {tls_summary} | Headers Checked: {len(res.headers)}"
        )
        report = _synthesize_security_report(clean, "HTTPS Endpoint", findings, telemetry)
        return {
            "ok": True,
            "target": clean,
            "type": "HTTPS URL",
            "findings_count": len(findings),
            "raw_findings": findings,
            "telemetry": telemetry,
            "report": report,
        }
    except Exception as e:
        return {"ok": False, "error": f"Request failed for {clean}: {type(e).__name__} ({e})"}


def scan_csv_vulnerabilities(file_bytes: bytes, filename: str, max_rows: int = 25000) -> dict:
    findings = []
    stats = {"rows_scanned": 0, "columns": 0, "formula_injections": 0, "secrets": 0, "injections": 0, "pii": 0}

    try:
        decoded = file_bytes.decode("utf-8-sig", errors="replace")
        sample = decoded[:4096]
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
        except csv.Error:
            dialect = csv.excel

        reader = csv.reader(io.StringIO(decoded), dialect)
        headers = next(reader, [])
        stats["columns"] = len(headers)

        for row_idx, row in enumerate(reader, start=2):
            if row_idx - 1 > max_rows:
                findings.append(f"INFO: Scan capped at {max_rows:,} rows for fast streaming performance.")
                break
            stats["rows_scanned"] += 1

            for col_idx, cell in enumerate(row):
                val = cell.strip()
                if not val:
                    continue
                col_name = headers[col_idx] if col_idx < len(headers) else f"col_{col_idx + 1}"

                if val[0] in ("=", "+", "-", "@") and not re.match(r"^[-+]?\d+(\.\d+)?$", val):
                    stats["formula_injections"] += 1
                    if len(findings) < 40:
                        findings.append(
                            f"HIGH [Row {row_idx}, Col '{col_name}']: CSV Formula/DDE Injection payload starting with '{val[0]}' (`{val[:45]}`)."
                        )

                for label, pat in SECRET_PATTERNS:
                    if pat.search(val):
                        stats["secrets"] += 1
                        if len(findings) < 40:
                            findings.append(f"CRITICAL [Row {row_idx}, Col '{col_name}']: Exposed {label} detected.")

                for label, pat in INJECTION_PATTERNS:
                    if pat.search(val):
                        stats["injections"] += 1
                        if len(findings) < 40:
                            findings.append(f"HIGH [Row {row_idx}, Col '{col_name}']: Embedded {label} (`{val[:45]}`).")

                for label, pat in PII_PATTERNS:
                    if pat.search(val):
                        stats["pii"] += 1
                        if stats["pii"] <= 5 and len(findings) < 40:
                            findings.append(f"MEDIUM [Row {row_idx}, Col '{col_name}']: Unmasked PII ({label}) found.")

        telemetry = (
            f"File: {filename} | Rows Scanned: {stats['rows_scanned']:,} | Columns: {stats['columns']} | "
            f"Formula Injections: {stats['formula_injections']} | Secrets: {stats['secrets']} | "
            f"SQLi/XSS: {stats['injections']} | PII Hits: {stats['pii']}"
        )
        report = _synthesize_security_report(filename, "CSV Dataset", findings, telemetry)
        return {
            "ok": True,
            "target": filename,
            "type": "CSV File",
            "findings_count": len(findings),
            "raw_findings": findings,
            "telemetry": telemetry,
            "report": report,
        }
    except Exception as e:
        return {"ok": False, "error": f"CSV parse error: {e}"}


def scan_pdf_vulnerabilities(file_bytes: bytes, filename: str, max_pages: int = 80) -> dict:
    findings = []
    extracted_urls = set()

    try:
        raw_sample = file_bytes[:400000].decode("latin-1", errors="ignore")
        dangerous_pdf_tags = {
            "/JavaScript": "CRITICAL: Embedded JavaScript (/JavaScript) found inside PDF object tree.",
            "/JS": "CRITICAL: Embedded /JS script stream detected in PDF.",
            "/OpenAction": "HIGH: Automatic execution trigger (/OpenAction) executes code/links on open.",
            "/AA": "HIGH: Additional Actions (/AA) event trigger present in PDF.",
            "/Launch": "CRITICAL: External command /Launch action embedded in PDF.",
            "/EmbeddedFile": "MEDIUM: Embedded file attachment (/EmbeddedFile) bundled inside PDF.",
        }
        for tag, alert in dangerous_pdf_tags.items():
            if tag in raw_sample:
                findings.append(alert)

        reader = PdfReader(io.BytesIO(file_bytes), strict=False)
        if reader.is_encrypted:
            findings.append("MEDIUM: PDF is password-encrypted; content text extraction restricted.")
            total_pages = 0
            pages_to_scan = 0
        else:
            total_pages = len(reader.pages)
            meta = reader.metadata or {}
            for meta_key in ("/Author", "/Creator", "/Producer"):
                if meta.get(meta_key):
                    findings.append(
                        f"LOW [Metadata {meta_key}]: Discloses internal authoring tool/identity (`{str(meta.get(meta_key))[:80]}`)."
                    )

            pages_to_scan = min(total_pages, max_pages)
            for p_idx in range(pages_to_scan):
                page_text = reader.pages[p_idx].extract_text() or ""
                for label, pat in SECRET_PATTERNS:
                    if pat.search(page_text):
                        findings.append(f"CRITICAL [Page {p_idx + 1}]: Exposed {label} found in document text.")
                for u in URL_EXTRACTOR.findall(page_text):
                    extracted_urls.add(u)
                    if u.startswith("http://"):
                        findings.append(f"MEDIUM [Page {p_idx + 1}]: Insecure cleartext HTTP link embedded (`{u[:70]}`).")

        telemetry = (
            f"File: {filename} | Pages Scanned: {pages_to_scan}/{total_pages} | "
            f"Embedded Links Found: {len(extracted_urls)}"
        )
        report = _synthesize_security_report(filename, "PDF Document", findings, telemetry)
        return {
            "ok": True,
            "target": filename,
            "type": "PDF Document",
            "findings_count": len(findings),
            "raw_findings": findings,
            "extracted_urls": sorted(extracted_urls)[:15],
            "telemetry": telemetry,
            "report": report,
        }
    except Exception as e:
        return {"ok": False, "error": f"PDF inspection error: {e}"}
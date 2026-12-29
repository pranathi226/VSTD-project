# Advanced Multi-Tool URL Security Scanner

The URL Security Scanner is a module of the VSTD SOC Platform that performs
**real, evidence-based** security assessments of URLs and domains, aggregates
results from multiple scanning engines, normalizes and de-duplicates findings,
computes a deterministic risk score, and **persistently stores** every URL, scan
history, per-tool output, vulnerability and generated report.

> **Defensive use only.** Active (intrusive) scanning is disabled by default and
> must be explicitly enabled *and* accompanied by an authorization
> acknowledgement for each request. Only scan domains you own or have **written
> authorization** to test.

---

## 1. Overview

Key capabilities:

- Submit a URL/domain for scanning with RFC-compliant validation.
- Run up to 16 scanning engines, plus built-in pure-Python website analysis.
- Normalize every engine's output into a single vulnerability format.
- De-duplicate identical findings across tools (SHA-256 fingerprint).
- Score severity + overall risk (0–100) and assign a security grade (A–F).
- Persist everything in PostgreSQL; repeated scans create **new** history rows
  and never overwrite prior reports.
- Export consolidated reports as **PDF**, **JSON** and **HTML**.
- Live progress via polling/WebSocket; dark cybersecurity dashboard.

If a scanning tool is not installed it is reported honestly as `unavailable` —
**no results are ever fabricated.**

---

## 2. Architecture

```
Browser ──HTTPS──► Flask frontend (:5000)  ──BFF proxy (+ minted JWT)──►  FastAPI (:8000)
                          │                                                   │
                          │  /security/*  (12 pages)                          │  /api/v1/*
                          │  /security/download/*  (binary report bridge)     │
                          ▼                                                   ▼
                    Jinja templates + vstd_security.js        URL Scanner routers & services
                                                                          │
        ┌─────────────────────────────────────────────────────────────────┼──────────────────────────┐
        ▼                         ▼                       ▼               ▼                ▼
  Scan orchestrator      Vulnerability normalizer      Risk scoring    Report generator   Storage
  (queue + semaphore)    (dedupe by fingerprint)       (0–100, A–F)    (PDF/JSON/HTML)   (artifacts, refs)
        │
        ▼
  Scanning engines
  ├── External CLI (subprocess wrappers, availability-detected)
  │     web : zap, nuclei, nikto, wapiti
  │     tls : sslyze, testssl.sh
  │     recon: nmap, whatweb, dnsrecon, subfinder, httpx
  ├── Built-in pure-Python checks (always available)
  │     security headers, HTTPS enforcement, TLS certificate, cookies,
  │     CORS, HTTP response anomalies, directory listing, information
  │     disclosure, outdated software/technology versions
  └── Reputation / threat-intelligence APIs
        Google Safe Browsing, VirusTotal, URLhaus, AbuseIPDB
```

Backend modules:

| Module | Path | Responsibility |
|---|---|---|
| Scan orchestration | `backend/services/scan_orchestrator.py` | Queue, plan resolution, concurrency, cancellation, resume |
| External tool framework | `backend/scanners/external.py` | Availability detection, safe subprocess exec, timeouts |
| Tool wrappers | `backend/scanners/url_tools.py` | ZAP, Nuclei, Nikto, Wapiti, SSLyze, testssl.sh, WhatWeb, DNSRecon, Subfinder, HTTPx, Nmap |
| Built-in web analysis | `backend/scanners/web_analysis.py` | Headers, HTTPS, cookies, CORS, directory listing, disclosure |
| TLS analysis | `backend/scanners/tls_scanner.py` | Certificate validation & expiry |
| Reputation | `backend/scanners/reputation.py` | Safe Browsing, VirusTotal, URLhaus, AbuseIPDB |
| Risk scoring | `backend/services/risk_scoring.py` | Deterministic 0–100 score + A–F grade |
| Report generation | `backend/services/report_generator.py` | PDF / JSON / HTML |
| Artifact storage | `backend/services/storage.py` | Large outputs → object storage; DB stores `local:<key>` refs |
| API | `backend/routers/url_scans.py` | All `/api/v1/*` URL-scanner endpoints |
| Models | `backend/models/url_security.py` | `ScannedURL`, `URLScan`, `ScanToolResult`, `ScanVulnerability`, `GeneratedReport` |
| Validation / SSRF | `backend/security/url_validation.py`, `target_validation.py` | URL normalization, private-IP / metadata blocking |

---

## 3. Installation

### 3.1 Prerequisites

- Python 3.10+ (3.11 recommended)
- PostgreSQL 13+ (optional — falls back to SQLite `instance/vstd.db`)
- Scanner binaries (optional — see §3.3). Missing tools are reported as `unavailable`.

### 3.2 Application setup

```bash
# 1. Virtual environment
python -m venv .venv
# Windows PowerShell
.\.venv\Scripts\Activate.ps1
# Linux/macOS
source .venv/bin/activate

# 2. Dependencies
pip install -r requirements.txt
pip install sslyze wapiti3          # Python-based scanning engines

# 3. Configuration
cp .env.example .env                # then edit secrets & API keys

# 4. Create the schema (SQLAlchemy create_all runs on startup; or use Alembic)
alembic upgrade head

# 5. Start the FastAPI backend
uvicorn backend.main:app --host 127.0.0.1 --port 8000

# 6. Start the Flask frontend (separate terminal)
python app.py
```

Access:

- Scanner dashboard: http://localhost:5000/security/dashboard
- FastAPI OpenAPI docs: http://localhost:8000/docs
- Health: http://localhost:8000/health/ready

### 3.3 Installing the scanning engines

| Tool | Identifier | Install (Debian/Ubuntu) | Install (Windows) |
|---|---|---|---|
| Nmap | `nmap` | `apt install nmap` | nmap.org installer |
| Nikto | `nikto` | `apt install nikto` | Perl + nikto.pl |
| WhatWeb | `whatweb` | `apt install whatweb` | Ruby gem |
| DNSRecon | `dnsrecon` | `apt install dnsrecon` | `pip install dnsrecon` |
| testssl.sh | `testssl` | `apt install testssl.sh` | WSL/Git Bash |
| SSLyze | `sslyze` | `pip install sslyze` | `pip install sslyze` |
| Wapiti | `wapiti` | `pip install wapiti3` | `pip install wapiti3` |
| Nuclei | `nuclei` | Go install / release binary | release binary |
| Subfinder | `subfinder` | Go install / release binary | release binary |
| HTTPx | `httpx` | ProjectDiscovery release | ProjectDiscovery release |
| OWASP ZAP | `zap` | `apt install zaproxy` | ZAP installer |

> **Note on `httpx`:** the scanner requires **ProjectDiscovery's** `httpx`
> (Go). The unrelated Python `httpx` HTTP client is rejected by an identity
> check, so installing it alone does not enable the `httpx` engine.

---

## 4. Environment variables

All secrets and API keys come from the environment (`.env`) — never hardcoded.

| Variable | Default | Purpose |
|---|---|---|
| `VSTD_ENV` | `development` | `development` / `testing` / `production` |
| `DATABASE_URL` | `sqlite:///instance/vstd.db` | PostgreSQL or SQLite connection |
| `SECRET_KEY` / `JWT_SECRET` / `ENCRYPTION_KEY` | insecure dev defaults | Must be set to strong values in production |
| `ARTIFACT_DIR` | `instance/artifacts` | Large raw outputs + generated reports |
| `STORAGE_BACKEND` | `local` | `local` or `s3` |
| `URL_SCAN_MAX_CONCURRENT` | `4` | Concurrent scan worker limit |
| `URL_SCAN_TOOL_TIMEOUT_SECONDS` | `300` | Per-tool wall-clock timeout |
| `ALLOW_ACTIVE_SCANNING` | `false` | Master switch for intrusive scanning |
| `ACTIVE_SCAN_ALLOWLIST` | *(empty)* | Comma-separated domains allowed for active scans |
| `RETENTION_REPORTS_DAYS` | `0` | Auto-purge artifacts older than N days (0 = keep) |
| `VIRUSTOTAL_API_KEY` | *(empty)* | VirusTotal reputation |
| `GOOGLE_SAFE_BROWSING_API_KEY` | *(empty)* | Google Safe Browsing |
| `ABUSEIPDB_API_KEY` | *(empty)* | AbuseIPDB IP reputation |
| `URLHAUS_API_URL` | `https://urlhaus-api.abuse.ch/v1` | URLhaus malware feed |
| `REPUTATION_API_TIMEOUT_SECONDS` | `15` | Timeout for reputation API calls |
| `BACKEND_API_URL` | `http://127.0.0.1:8000` | Frontend → backend base URL (set to `http://backend:8000` in Compose) |

An API provider with no key configured is skipped and reported as unavailable —
it is never replaced with fake data.

---

## 5. Scanning workflow

1. User submits a URL (New URL Scan page or `POST /url-scans`).
2. The URL is validated and normalized per RFC standards.
3. The target is verified as publicly accessible and in allowed scope (SSRF controls).
4. Domain/DNS information is resolved.
5. Authorization + scanning-scope constraints are validated (active scans).
6. A unique scan ID is created and a scan record initialized.
7. The scan is queued and dispatched to background execution.
8. All compatible engines are executed concurrently.
9. Raw output from every engine is collected.
10. Outputs are normalized to a common vulnerability format.
11. Duplicate findings are removed (SHA-256 fingerprint).
12. Severity + overall risk score and grade are computed.
13. A consolidated report is generated.
14. Results and metadata are persisted (URL, history, tool results, vulns, reports).
15. The dashboard is updated (polling / WebSocket).

**Statuses:** `queued` → `running` → `completed` | `completed_with_errors` | `failed` | `cancelled`.

---

## 6. API reference

Base path: `/api/v1`. All endpoints require a JWT bearer token. Roles: `Viewer`
< `Operator` < `Analyst` < `Admin`.

### Scan lifecycle

| Method | Path | Role | Description |
|---|---|---|---|
| `POST` | `/url-scans` | Operator+ | Validate & queue a scan. Body: `{url, scan_type, authorized, tools[], options{}}`. Returns `{scan_id, url_id, status, message}` (201). |
| `GET` | `/url-scans` | Viewer+ | List scan history. Filters: `url_id`, `status`, `scan_type`, `skip`, `limit`. |
| `GET` | `/url-scans/{scan_id}` | Viewer+ | Full scan detail (counts, tools, score, grade, scope). |
| `GET` | `/url-scans/{scan_id}/status` | Viewer+ | Lightweight progress (planned/executed/failed/unavailable, findings). |
| `GET` | `/url-scans/{scan_id}/results` | Viewer+ | Per-tool results + normalized vulnerabilities. |
| `POST` | `/url-scans/{scan_id}/cancel` | Operator+ | Cancel a queued/running scan. |
| `GET` | `/url-scans/{scan_id}/report/{fmt}` | Viewer+ | Download report. `fmt` ∈ `pdf`, `json`, `html`. |

### URL inventory

| Method | Path | Role | Description |
|---|---|---|---|
| `GET` | `/url-inventory` | Viewer+ | Inventory rows with aggregate severity counts. Filters: `search`, `risk`, `status`, `sort`. |
| `GET` | `/url-inventory/export` | Viewer+ | CSV export of the inventory. |
| `GET` | `/url-inventory/{url_id}` | Viewer+ | URL detail + scan history. |
| `POST` | `/url-inventory/{url_id}/rescan` | Operator+ | Queue a new scan of a previously scanned URL. |
| `GET` | `/url-inventory/{url_id}/compare` | Viewer+ | Side-by-side comparison of the two latest scans. |

### Dashboard, tools & search

| Method | Path | Role | Description |
|---|---|---|---|
| `GET` | `/security-dashboard/summary` | Viewer+ | KPI aggregates (URLs, scans, severity counts, avg score). |
| `GET` | `/security-dashboard/overview` | Viewer+ | Charts: severity distribution, status breakdown, activity timeline, most-vulnerable domains, latest reports. |
| `GET` | `/security-tools` | Viewer+ | Tool catalogue with installed/available status + versions. |
| `GET` | `/vulnerability-explorer` | Viewer+ | Searchable vulnerabilities. Filters: `search`, `severity`, `tool`, `category`. |

### Example

```bash
# Submit a passive scan
curl -X POST http://localhost:8000/api/v1/url-scans \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"url":"https://example.com","scan_type":"passive"}'

# Download the PDF report
curl -H "Authorization: Bearer $TOKEN" \
  -o report.pdf http://localhost:8000/api/v1/url-scans/1/report/pdf
```

---

## 7. Database schema

Five tables (see `backend/models/url_security.py` and the Alembic migration
`alembic/versions/0001_url_security_scanner.py`):

| Table | Purpose |
|---|---|
| `scanned_urls` | One row per unique normalized URL; latest aggregate posture. |
| `url_scans` | One row per scan execution; **never mutated** once completed. |
| `scan_tool_results` | Per-tool raw + parsed output, status, duration. |
| `scan_vulnerabilities` | Normalized, de-duplicated findings with evidence/remediation. |
| `generated_reports` | Exported PDF/JSON/HTML artifact references. |

Foreign keys use `ON DELETE CASCADE`; indexes cover `user_id`, `url_id`,
`domain`, `scan_status`, `severity`, `category`, `fingerprint`, etc. Large raw
outputs are stored via `backend/services/storage.py`; only the `local:<key>`
reference is written to the DB.

**Migrations**

```bash
alembic upgrade head              # apply
alembic downgrade 0001_url_security   # revert the URL-scanner migration
```

> The base SOC tables are created by `Base.metadata.create_all()` at startup.
> On a fresh database, start the backend once (or create the base tables) before
> running the URL-scanner migration, which declares foreign keys to `users`.

---

## 8. Security controls

- **SSRF protection** — URL normalization + strict allowlist validation.
- **Private IP / loopback / cloud-metadata blocking** (`169.254.169.254`, `file://`, etc.).
- **DNS-rebinding protection** and **redirect destination validation**.
- **Rate limiting** on all endpoints (scan submit = 20/min).
- **RBAC** enforced server-side (`require_viewer/operator/analyst/admin`).
- **Input sanitization** and XSS-safe rendering; SQLi protection via the ORM.
- **Secure headers** and CSRF-safe, HTTP-only, SameSite session cookies.
- **Audit logging** for every action.
- **Subprocess isolation** — no shell interpolation; argument lists only.
- **Execution limits** — per-tool wall-clock timeout + concurrency semaphore.
- **Worker isolation / restricted network** — Compose attaches the backend to a
  dedicated `scanner_egress` network; scanning can be moved into dedicated
  workers that are the only containers on that network.
- **Authorization constraint** — active scanning requires `ALLOW_ACTIVE_SCANNING=true`
  plus a per-request `authorized: true` acknowledgement; destructive, DoS and
  brute-force tests are never run.

---

## 9. Deployment

### 9.1 Docker Compose

```bash
cp .env.example .env      # set strong SECRET_KEY/JWT_SECRET/ENCRYPTION_KEY & API keys
docker compose up --build -d
```

Services: `postgres` (15-alpine), `backend` (FastAPI + scanning engines,
ports 8000, `NET_RAW`/`NET_ADMIN` for Nmap, `artifacts` volume), `frontend`
(Flask, port 5000). Networks: `vstd_internal` and `scanner_egress`.

The image bundles Nmap, Nikto, WhatWeb, DNSRecon, testssl.sh, SSLyze, Wapiti and
the ProjectDiscovery tools (Nuclei, Subfinder, HTTPx). OWASP ZAP is **not**
bundled by default (large Java footprint) — install it separately or extend the
image; the scanner will otherwise report it as `unavailable`.

### 9.2 Reverse proxy (Nginx)

Terminate TLS at Nginx, forward `/` to the frontend (`:5000`) and `/api/` to the
backend (`:8000`); set `FORCE_HTTPS=true`, `SESSION_COOKIE_SECURE=true`, and a
restrictive `CORS_ORIGINS`. Use a firewall/egress proxy on `scanner_egress` to
whitelist authorized scan targets.

### 9.3 Production checklist

- [ ] Strong `SECRET_KEY`, `JWT_SECRET`, `ENCRYPTION_KEY` (startup is blocked otherwise).
- [ ] PostgreSQL `DATABASE_URL` configured; run `alembic upgrade head`.
- [ ] `ALLOW_ACTIVE_SCANNING` kept `false` unless required; set `ACTIVE_SCAN_ALLOWLIST`.
- [ ] Reputation API keys set (or intentionally left blank).
- [ ] `ARTIFACT_DIR` on a persistent volume; `RETENTION_REPORTS_DAYS` set as needed.
- [ ] TLS + secure cookies + restrictive CORS at the proxy.

---

## 10. Test results

Verified on the reference development environment (Windows, Python 3.13,
SQLite fallback — external tools not installed, so they report `unavailable`).

**Backend end-to-end (passive scan of a live target)**

| Check | Result |
|---|---|
| `POST /url-scans` (passive) | 201, `scan_id` returned |
| Final scan status | `completed_with_errors` (external tools unavailable) |
| Findings normalized | 9 vulnerabilities (built-in checks) |
| Risk score / grade | 38.5 / **D** |
| Rescan of same URL | new `url_scans` row; previous history preserved |
| `/url-scans/{id}/report/json` | 200, 11 642 bytes, `application/json` |
| `/url-scans/{id}/report/html` | 200, 12 234 bytes, `text/html` |
| `/url-scans/{id}/report/pdf` | 200, 7 385 bytes, `application/pdf` |
| `/url-inventory/export` | 200, `text/csv` |
| `/security-dashboard/summary` & `/overview` | 200, correct aggregates |
| `/vulnerability-explorer` | 200, filters working |
| `/security-tools` | 200, 16 tools listed |

**Alembic migration**

| Check | Result |
|---|---|
| `alembic upgrade head` | Success — all 5 tables + indexes created |
| `alembic downgrade` | Reverts cleanly |

**Frontend**

| Check | Result |
|---|---|
| 10 `/security/*` pages | 200 with expected markers |
| Unauthenticated access | 302 → `/login?next=%2Fsecurity%2Fdashboard` |
| BFF proxy (summary/tools) | 200 |
| CSV download (proxy) | 200, `text/csv`, 321 bytes |
| PDF download (proxy) | 200, 7 381 bytes |

**SSRF controls**

| Target | Result |
|---|---|
| `https://example.com` (public) | Allowed |
| `http://127.0.0.1:8000/` | Allowed only in dev (`allow_private_in_dev`) |
| `169.254.169.254` (metadata) | **Blocked** |
| `file:///etc/passwd` | **Blocked** |

> External scanning engines (Nmap, Nuclei, Nikto, ZAP, Wapiti, SSLyze, testssl.sh,
> WhatWeb, DNSRecon, Subfinder, HTTPx) were **not installed** in the test
> environment, so they were correctly reported as `unavailable`. Install them
> (§3.3) and re-run to exercise the external engines.

---

## 11. Limitations

- External engines degrade gracefully: an unavailable/failed tool never aborts
  the scan and never produces fabricated findings.
- Active scanning is disabled by default and bound by `ACTIVE_SCAN_ALLOWLIST`.
- Reputation coverage depends on configured API keys.
- testssl.sh is a POSIX shell script and is reported unavailable on plain Windows
  (use WSL/Git Bash or the Docker image).

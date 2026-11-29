# VSTD — Code Wiki

> **Visual Threat Detection (VSTD) — SOC Operations Platform v2.0**
> An enterprise-grade **defensive** Security Operations Center platform for authorized
> asset discovery, threat-intelligence enrichment, MITRE ATT&CK classification,
> risk prioritization, **real-time monitoring**, and **adaptive learning from previous attackers**.

---

## Table of Contents

1. [What This Project Is](#1-what-this-project-is)
2. [High-Level Architecture](#2-high-level-architecture)
3. [Repository Structure](#3-repository-structure)
4. [Major Modules & Responsibilities](#4-major-modules--responsibilities)
5. [Key Classes & Functions](#5-key-classes--functions)
6. [Data Model (Database Tables)](#6-data-model-database-tables)
7. [Runtime Data Flow](#7-runtime-data-flow)
8. [REST API Reference](#8-rest-api-reference)
9. [Detection, Risk, Correlation & Learning](#9-detection-risk-correlation--learning)
10. [Real-Time Subsystem](#10-real-time-subsystem)
11. [Frontend Display Layer](#11-frontend-display-layer)
12. [Dependency Relationships](#12-dependency-relationships)
13. [Configuration & Environment](#13-configuration--environment)
14. [Running the Project](#14-running-the-project)
15. [Testing & Quality Gates](#15-testing--quality-gates)
16. [Upgrade & Extension Guide ("Tools to Upgrade")](#16-upgrade--extension-guide-tools-to-upgrade)
17. [Security Posture](#17-security-posture)
18. [Upgrade Log (Changes Applied)](#18-upgrade-log-changes-applied)

---

## 1. What This Project Is

VSTD is a two-tier, defensive security operations platform:

| Tier | Technology | Port | Role |
|---|---|---|---|
| **Frontend** | Flask + Jinja2 + Socket.IO | `5000` | Serves SOC UI, session auth, **real-time WebSocket push**, API proxy |
| **Backend** | FastAPI + SQLAlchemy 2.0 | `8000` | Versioned REST API (`/api/v1`), auth/RBAC, scanners, detection, risk, correlation, learning |
| **Datastore** | PostgreSQL (prod) / SQLite (dev) | `5432` / file | Unified persistence for all domain models |

**Core capabilities**

- Authorized asset discovery via 7 modular scanners (Nmap, DNS, TLS, Port, Web, Host, VirusTotal).
- Rule-based threat detection mapped to **MITRE ATT&CK** techniques.
- Explainable **0–100 risk scoring** with factor breakdown.
- Event **correlation** into attack chains and auto-opened incidents.
- **Adaptive threat learning**: the platform remembers previously seen attackers, escalates repeat offenders, and reports them on the display.
- **Real-time**: new detections are streamed to the dashboard the moment they are stored.

> ⚖️ **Defensive boundary:** intended exclusively for authorized system assessment and security monitoring. Unauthorized scanning of external infrastructure is prohibited.

---

## 2. High-Level Architecture

```
                          ┌────────────────────────┐
                          │     Web Browser        │
                          └───────────┬────────────┘
                                      │ HTTPS  +  WebSocket (Socket.IO)
                                      ▼
                          ┌────────────────────────┐
                          │   Flask Web Frontend   │  app.py
                          │   (Port 5000)          │
                          │  • Jinja2 templates    │
                          │  • session auth        │
                          │  • real-time broadcaster│
                          │  • /api/v1 proxy (JWT) │
                          └───────────┬────────────┘
                                      │ REST / short-lived JWT
                                      ▼
                          ┌────────────────────────┐
                          │     FastAPI API        │  backend/main.py
                          │   (Port 8000)          │
                          └───────────┬────────────┘
                                      │
        ┌───────────────┬─────────────┼───────────────┬────────────────┐
        ▼               ▼             ▼               ▼                ▼
 ┌─────────────┐ ┌─────────────┐ ┌──────────┐ ┌─────────────┐ ┌──────────────┐
 │ Scanner     │ │ Detection   │ │ Risk     │ │ Correlation │ │ Adaptive     │
 │ Engine      │ │ Engine      │ │ Engine   │ │ Engine      │ │ Learner      │
 │ (7 modules) │ │ (MITRE)     │ │ (0–100)  │ │ (incidents) │ │ (attacker    │
 │             │ │             │ │          │ │             │ │  memory)     │
 └──────┬──────┘ └──────┬──────┘ └────┬─────┘ └──────┬──────┘ └──────┬───────┘
        └───────────────┴─────────────┴──────────────┴────────────────┘
                                      ▼
                          ┌────────────────────────┐
                          │ PostgreSQL / SQLite    │
                          │ (vstd.db)              │
                          └────────────────────────┘
```

**Key design characteristics**

- **Decoupled tiers**: the Flask UI never touches the DB for API data; it proxies to FastAPI with a short-lived (5-minute) JWT minted from the Flask session. Both tiers *do* share the same database file/instance (needed for the real-time broadcaster).
- **Modular, pluggable scanners** via a central `ScannerRegistry`.
- **Normalized outputs**: every scanner returns a `ScannerOutput` carrying `NormalizedFinding` items, so downstream engines are scanner-agnostic.
- **Layered security**: SSRF target validation, RBAC, rate limiting, account lockout, security headers, encrypted API keys.

---

## 3. Repository Structure

```
VisualThreatDashboard/
├── app.py                     # Flask frontend app + Socket.IO real-time broadcaster
├── backend/
│   ├── main.py                # FastAPI app, lifespan seeding, router registration
│   ├── config.py              # Env-based settings + startup secret validation
│   ├── database.py            # SQLAlchemy engine/session, Base, SQLite/Postgres handling
│   ├── auth.py                # JWT + password hashing + account lockout
│   ├── models/                # SQLAlchemy ORM models (one file per domain area)
│   ├── schemas/               # Pydantic request/response schemas
│   ├── routers/               # Versioned API route handlers
│   ├── scanners/              # BaseScanner + 7 scanners + registry
│   ├── detection/             # Detection engine, rules catalog, MITRE database
│   ├── correlation/           # Event → incident correlation engine
│   ├── risk/                  # 0–100 risk scoring engine
│   ├── learning/              # AdaptiveThreatLearner (NEW)
│   ├── security/              # SSRF validation, RBAC, rate limiter, security headers
│   ├── services/              # Scan dispatcher, file scanner, crypto helpers
│   ├── workers/               # Async scan worker manager (concurrency semaphore)
│   └── utils/                 # Audit logging helper
├── templates/                 # Jinja2 SOC UI (base, dashboard, incidents, scan_tools, …)
├── tests/                     # pytest unit + integration tests
├── alembic/                   # Migration scaffolding
├── instance/                  # SQLite database files (runtime)
├── requirements.txt
├── Dockerfile / docker-compose.yml
├── .github/workflows/ci.yml   # Ruff + Bandit + pytest
└── *.md                       # Per-topic docs (ARCHITECTURE, SECURITY, API, …)
```

---

## 4. Major Modules & Responsibilities

| Module | Path | Responsibility |
|---|---|---|
| **Config** | `backend/config.py` | Environment profiles (dev/test/prod), secret validation at startup, all tunables. |
| **Database** | `backend/database.py` | Engine + session factory; Postgres→SQLite fallback; SQLite WAL pragmas; `get_db` dependency. |
| **Auth** | `backend/auth.py` | Password policy, bcrypt hashing (via Werkzeug), JWT access/refresh tokens, lockout, `get_current_user`. |
| **Security** | `backend/security/` | SSRF/private-IP target validation, RBAC role hierarchy, sliding-window rate limiter, HTTP security headers middleware. |
| **Models** | `backend/models/` | 17 ORM entities (see §6). |
| **Schemas** | `backend/schemas/` | Pydantic I/O contracts; `*Out` models use `from_attributes=True`. |
| **Routers** | `backend/routers/` | Auth, scans, assets, findings, incidents, events, audit, api-keys, **threat-actors**. |
| **Scanners** | `backend/scanners/` | `BaseScanner` interface, 7 implementations, `ScannerRegistry`. |
| **Detection** | `backend/detection/` | `DetectionEngine` (rule evaluation), `BUILTIN_RULES`, `MITRE_DATABASE`. |
| **Risk** | `backend/risk/engine.py` | `RiskEngine.calculate_finding_risk` — explainable scoring. |
| **Correlation** | `backend/correlation/engine.py` | `CorrelationEngine.correlate_events_for_ip` — groups events into incidents. |
| **Learning** | `backend/learning/engine.py` | `AdaptiveThreatLearner` — profiles attackers, escalates repeat offenders. **(NEW)** |
| **Services** | `backend/services/` | `dispatch_scan` router, `file_scanner` signature engine, Fernet `crypto`. |
| **Workers** | `backend/workers/scan_worker.py` | `ScanWorkerManager` concurrency semaphore. |
| **Utils** | `backend/utils/audit.py` | `log_audit_event` with sensitive-field redaction. |
| **Frontend** | `app.py`, `templates/` | Flask UI, session auth, API proxy, **real-time broadcaster**. |

---

## 5. Key Classes & Functions

### 5.1 Backend application — `backend/main.py`
- `lifespan(app)` — creates tables (`Base.metadata.create_all`) and seeds default tools; the initial administrator is provisioned from `INITIAL_ADMIN_EMAIL` / `INITIAL_ADMIN_PASSWORD` when set (credentials are never hardcoded), otherwise the first account self-registers via `/register`.
- `add_request_id_and_audit` middleware — stamps every response with `X-Request-ID`.
- `global_exception_handler` — uniform JSON error envelope (details only when `DEBUG`).
- Registers all v1 routers plus legacy unversioned aliases.
- Health: `GET /health`, `/health/live`, `/health/ready`.

### 5.2 Frontend — `app.py`
- `login` / `register` / `logout` — session-based auth, audit-logged.
- `api_proxy(path)` — mints a 5-minute JWT and forwards `/api/v1/*` to FastAPI via `httpx`.
- `broadcast_threat_feed()` — **real-time** background task; polls for new `SecurityEvent`/`Incident` rows (by id cursor) and emits `threat_feed` / `incident_feed` Socket.IO events. **(NEW)**
- `_serialize_threat_event()` / `_init_feed_cursor()` — feed payload shaping + cursor priming. **(NEW)**

### 5.3 Auth & security
- `validate_password_strength`, `hash_password`, `verify_password` — `backend/auth.py`.
- `create_access_token` / `create_refresh_token` / `get_current_user` — JWT lifecycle with lockout checks.
- `sanitize_and_validate_target` — the SSRF gate; blocks private/loopback/link-local/metadata IPs (and hostnames resolving to them).
- `require_role(allowed_roles)` (+ `require_admin/analyst/operator/viewer`) — RBAC dependency factory.
- `SlidingWindowRateLimiter` / `check_rate_limit` — per-IP throttling.

### 5.4 Scanner layer — `backend/scanners/`
- `BaseScanner` (ABC) with `async scan(target, options) -> ScannerOutput`.
- `NormalizedFinding` / `ScannerOutput` — the canonical normalization contract.
- `ScannerRegistry.get(name)` — lazily instantiates the requested scanner class.

| Scanner | `name` | Produces |
|---|---|---|
| `NmapScanner` | `nmap` | Open ports, services, OS hints (`-sV -oG`) |
| `DNSScanner` | `dns` | Resolved IPs, DNS resolution failures |
| `TLSScanner` | `tls` | Cert issuer/subject/expiry, cipher, protocol version |
| `PortScanner` | `port` | Async TCP probes + banners (pure Python) |
| `WebScanner` | `web` | Missing security headers (HSTS, CSP, XFO, XCTO) |
| `HostScanner` | `host` | OS, CPU/mem, suspicious processes |
| `ThreatIntelScanner` | `virustotal` | VirusTotal v3 IP/domain reputation |

### 5.5 Downstream engines
- `DetectionEngine.evaluate_scan_result(...)` — converts parsed scan data into rule-backed `Finding`s.
- `RiskEngine.calculate_finding_risk(...)` — returns `RiskScoreBreakdown` (score, level, factors, explanation).
- `CorrelationEngine.correlate_events_for_ip(ip)` — ≥3 related events for an identifier auto-open an `Incident`.
- `AdaptiveThreatLearner.learn(...)` / `.get_actor(...)` / `.escalation_bonus(...)` — **learning** (see §9.4).

### 5.6 Scan pipeline — `backend/routers/scans.py`
- `create_scan_job` (Operator+) — validates target, queues `ScanJob`, schedules background execution.
- `_execute_scan_job` — runs `dispatch_scan`, persists `ScanResult`, then `_persist_scan_intelligence`.
- `_persist_scan_intelligence` — the orchestration core:
  1. Upsert `Asset` (+ resolve IP),
  2. Upsert `Service`s from open ports,
  3. Persist `NormalizedFinding`s **with `RiskEngine` scores**,
  4. Run `DetectionEngine` rules,
  5. **`AdaptiveThreatLearner.learn(...)`** and escalate repeat offenders, **(NEW)**
  6. Update asset risk, write `SecurityEvent`, run `CorrelationEngine`.

---

## 6. Data Model (Database Tables)

| Table | Model | Purpose |
|---|---|---|
| `users` | `User` (`UserRole`) | Accounts, RBAC role, lockout counters, Flask-Login interop. |
| `assets` | `Asset` | Inventoried hosts (IP unique, hostname, OS, criticality, risk). |
| `services` | `Service` | Open ports/services discovered on an asset. |
| `scan_jobs` | `ScanJob` | Requested scans (target, tool, status, progress, owner). |
| `scan_results` | `ScanResult` | Raw + parsed output, threat score, duration. |
| `authorized_targets` | `AuthorizedTarget` | Optional allow-list for scan authorization enforcement. |
| `findings` | `Finding` | Evidence-backed detections with MITRE + risk score + status. |
| `vulnerabilities` | `Vulnerability` | CVE/CVSS/CWE detail attached to a finding. |
| `security_events` | `SecurityEvent` | Normalized event stream (source/dest, severity, MITRE). |
| `incidents` | `Incident` | Correlated attack chains / analyst cases. |
| `incident_events` | `IncidentEvent` | Join table: incident ↔ security events. |
| `threat_indicators` | `ThreatIndicator` | IOC enrichment (ip/domain/url/hash verdicts). |
| `threat_actors` | `ThreatActor` | **Learned attacker memory** — attack counts, techniques, threat level, known-offender flag. **(NEW)** |
| `audit_logs` | `AuditLog` | Application/security audit trail (redacted details). |
| `detection_rules` | `DetectionRule` | Persistable rule catalog (rule_id, severity, MITRE, config). |
| `api_keys` | `APIKey` | Fernet-encrypted third-party keys per user. |
| `tools` | `Tool` | Scanner tool registry surfaced to the UI. |

Relationship highlights: `User → ScanJob → ScanResult → Finding`; `Asset → Service/Finding`;
`Incident ← IncidentEvent → SecurityEvent`; `ThreatActor` keyed by `identifier` (IP/domain).

---

## 7. Runtime Data Flow

```
1. Analyst submits scan (UI Scanner Console → Flask /api/v1 proxy → FastAPI POST /scans)
2. sanitize_and_validate_target() enforces SSRF policy
3. ScanJob queued → _execute_scan_job (BackgroundTasks) → dispatch_scan → ScannerRegistry
4. Scanner runs → NormalizedFinding[] + parsed_result
5. _persist_scan_intelligence:
     Asset/Service upsert → Findings (+RiskEngine) → DetectionEngine rules
       → AdaptiveThreatLearner.learn()  → escalate repeat attackers
       → SecurityEvent → CorrelationEngine → Incident (if threshold met)
6. Flask broadcaster detects new SecurityEvent/Incident rows
       → emits `threat_feed` / `incident_feed` over WebSocket
7. Browser renders rows instantly on the Live Threat Feed panel (+ toast for critical)
```

---

## 8. REST API Reference

Base: `/api/v1` (legacy unversioned aliases exist for a subset).

### Auth
| Method | Path | Auth | Description |
|---|---|---|---|
| POST | `/auth/register` | public (rate-limited) | Register; first user becomes Admin. |
| POST | `/auth/login` | public (rate-limited) | Returns access + refresh JWT. |
| GET | `/auth/me` | user | Current user profile. |

### Scans (Operator+ to create, Viewer+ to read)
| Method | Path | Description |
|---|---|---|
| POST | `/scans` | Queue a scan after SSRF validation. |
| GET | `/scans` | List the caller's scan jobs. |
| GET | `/scans/{id}` | Job status. |
| GET | `/scans/{id}/results` | Parsed + raw results. |
| POST | `/scans/{id}/cancel` | Cancel a queued/running job. |

### Assets / Findings / Events / Incidents
| Method | Path | Description |
|---|---|---|
| GET | `/assets`, `/assets/{id}` | Inventory with services. |
| GET | `/findings`, `/findings/{id}` | Normalized findings (filter by severity/status). |
| GET | `/events` | Security event stream (filter by type/severity). |
| GET/POST | `/incidents` | List / create incidents (Analyst+ to create). |
| GET/PATCH | `/incidents/{id}` | Detail / update (status, assignee, notes). |

### Threat Actors **(NEW)**
| Method | Path | Description |
|---|---|---|
| GET | `/threat-actors` | Learned attackers (repeat offenders first). Filters: `known_only`, `min_attacks`, `threat_level`. |
| GET | `/threat-actors/{id}` | Single learned profile. |

### Audit / API keys / Tools / Health
| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/audit` | Admin | Application audit logs. |
| GET/POST/DELETE | `/api-keys` | Analyst+/Viewer | Encrypted third-party keys (masked on read). |
| GET | `/tools` | public | Active scanner tools. |
| GET | `/health`, `/health/live` | public | Liveness. |
| GET | `/health/ready` | public | Readiness (DB check). |

Interactive docs: `http://localhost:8000/docs` (Swagger) and `/redoc`.

---

## 9. Detection, Risk, Correlation & Learning

### 9.1 Detection rules (`backend/detection/rules.py`)
`RuleDefinition` catalog: `NET-001` (port scan, T1046), `AUTH-001` (auth failures, T1078),
`WEB-001` (missing headers, T1190), `TLS-001` (weak/expired TLS, T1190).

### 9.2 MITRE ATT&CK (`backend/detection/mitre.py`)
`MITRE_DATABASE` maps technique ids (T1046, T1059, T1078, T1003, T1566, T1021, T1190) to
name/tactic/description/detection guidance via `get_mitre_info(id)`.

### 9.3 Risk scoring (`backend/risk/engine.py`)
`RiskEngine.calculate_finding_risk(severity, confidence, cvss, asset_criticality, is_internet_exposed)`:

```
raw = (base_severity + cvss_impact + asset_criticality + exposure) × confidence_multiplier
score = clamp(raw, 0, 100)   →  level: Critical ≥80, High ≥60, Medium ≥40, Low ≥20, else Informational
```
Every score ships with a human-readable `explanation` and per-factor `factors` dict.

### 9.4 Adaptive Learning — `AdaptiveThreatLearner` **(NEW)**
Purpose: **learn from previous attackers** and surface repeat offenders on the display.

- Memory row per identifier (`ThreatActor`): `attack_count`, `observation_count`, `distinct_techniques`,
  `distinct_categories`, `tools_used`, `severity_peak`, `max/avg_risk_score`, `threat_level`, `is_known_attacker`.
- `learn(db, identifier, tool, findings, identifier_type)` — folds one observation into the profile
  (increments counts, unions techniques/categories/tools, updates risk aggregates, recomputes threat level).
- **Escalation policy** (`escalation_bonus`):
  | Prior attacks | Risk bonus |
  |---|---|
  | ≥ 2 | +5 |
  | ≥ 3 | +10 |
  | ≥ 5 | +15 |
  | ≥ 10 | +25 |
- **Threat level derivation**: `Critical` if peak severity Critical or attacks ≥10; `High` if peak High or attacks ≥5;
  `Medium` if peak Medium or attacks ≥2; else `Low`. `is_known_attacker = attack_count ≥ 2`.
- When a bonus applies, each finding's `risk_score` is raised (capped at 100) and its `evidence` is tagged with
  `repeat_attacker`, `attack_count`, and `threat_actor_level`. The originating `SecurityEvent.raw_event`
  embeds a `threat_actor` block used by the real-time feed.

### 9.5 Correlation (`backend/correlation/engine.py`)
`correlate_events_for_ip(ip)` — if ≥3 events reference an identifier (and no open incident already covers it),
auto-opens a severity-scaled `Incident`, aggregates MITRE techniques, and links events via `IncidentEvent`.

---

## 10. Real-Time Subsystem **(NEW)**

Implemented in `app.py` + dashboard JS; transport is Socket.IO (WebSocket with polling fallback).

- **Cursor model**: `_feed_cursor = {event_id, incident_id}` starts at the current DB head (`_init_feed_cursor`)
  so only *new* rows stream.
- **Broadcaster**: `broadcast_threat_feed()` runs as a Socket.IO background task (2s cadence), queries for
  `SecurityEvent.id > cursor` and `Incident.id > cursor`, enriches each event with its `ThreatActor` memory
  (attack count / threat level / known-attacker), and emits:
  - `threat_feed` → `{ events: [...] }`
  - `incident_feed` → `{ incidents: [...] }`
- **Client**: `templates/dashboard.html` connects with `io({transports:['websocket','polling']})`, listens for
  the two events, prepends rows into `#live-feed-body`, updates a LIVE/OFFLINE pulse badge, caps the feed at
  50 rows, and raises a `danger` toast for Critical events.
- **Robustness**: the loop wraps each cycle in try/except and always closes its session, so transient DB
  errors never kill the stream.

> The 30-second dashboard HTTP poll remains as a resilient fallback; the WebSocket channel provides the
> sub-second "real-time" experience.

---

## 11. Frontend Display Layer

- `templates/base.html` — shell: sidebar nav, ambient theme, toast system, Chart.js + Socket.IO includes.
- `templates/dashboard.html` — metric cards (Critical/High/Assets/Posture), 7-day timeline chart,
  severity doughnut, **Live Threat Feed** (real-time), Top Findings, Active Incidents.
- Other views: `assets`, `vulnerabilities`, `incidents`, `global_threats`, `scan_tools`, `audit`,
  `settings`, `login`, `register`.
- **Attacker-memory display**: the Live Threat Feed's "Attacker Memory" column shows `Known attacker ×N (level)`
  for previously-seen identifiers, or `1st seen` for new ones.

---

## 12. Dependency Relationships

```
routers/* ─┬─> auth.py (JWT, get_current_user)
           ├─> security/rbac.py ─> auth.py ─> models.user
           ├─> security/target_validation.py ─> config
           ├─> services/scanner.py ─> scanners/registry ─> scanners/*.base
           ├─> detection/engine.py ─> detection/rules + detection/mitre
           ├─> risk/engine.py
           ├─> correlation/engine.py ─> models.*
           ├─> learning/engine.py ─> models.threat_actor        (NEW)
           └─> utils/audit.py ─> models.audit

app.py (Flask) ─> backend.config, backend.database, backend.models,
                  backend.auth, backend.utils  (+ its own Socket.IO broadcaster)
```

External runtime dependencies: `flask`, `flask-socketio`/`simple-websocket`, `fastapi`, `uvicorn`,
`sqlalchemy`, `alembic`, `asyncpg`, `jose`/`pyjwt`, `passlib`/`werkzeug`, `cryptography`, `httpx`,
`psutil`, `dnspython`, `pandas`/`numpy`, and the optional **`nmap`** binary.

---

## 13. Configuration & Environment

Settings live in `backend/config.py`, loaded from `.env` (see `.env.example`). Profiles: `development`,
`testing`, `production` (selected by `VSTD_ENV`). In **production**, insecure-default secrets abort startup.

| Variable | Default | Notes |
|---|---|---|
| `VSTD_ENV` | `development` | `development` / `testing` / `production` |
| `SECRET_KEY`, `JWT_SECRET`, `ENCRYPTION_KEY` | insecure dev values | **Must** be strong in production |
| `DATABASE_URL` | `sqlite:///instance/vstd.db` | Postgres used automatically if reachable |
| `JWT_ACCESS_TOKEN_EXPIRE_MINUTES` / `..._REFRESH_..._DAYS` | 30 / 7 | Token lifetimes |
| `CORS_ORIGINS` | `localhost:5000,127.0.0.1:5000` | Comma-separated |
| `RATE_LIMIT_LOGIN` / `RATE_LIMIT_API` | 5 / 60 per min | Sliding-window limits |
| `ACCOUNT_LOCKOUT_ATTEMPTS` / `..._MINUTES` | 5 / 15 | Lockout policy |
| `MAX_CONCURRENT_SCANS` / `SCAN_TIMEOUT_SECONDS` | 5 / 300 | Scan worker limits |
| `REQUIRE_TARGET_AUTHORIZATION` | `false` | Enforce the `authorized_targets` allow-list |
| `VIRUSTOTAL_API_KEY` | empty | Enables the VirusTotal scanner |
| `RETENTION_*_DAYS` | 0 (forever) | Data-retention windows |

---

## 14. Running the Project

### Prerequisites
- Python **3.10+**
- (Optional) PostgreSQL 13+ — otherwise SQLite `instance/vstd.db` is used
- (Optional) `nmap` on PATH for the nmap scanner

### Local (two terminals)
```bash
# Setup
python -m venv venv
.\venv\Scripts\Activate.ps1        # Windows PowerShell
pip install -r requirements.txt
copy .env.example .env             # then edit secrets

# Terminal 1 — FastAPI backend
uvicorn backend.main:app --host 127.0.0.1 --port 8000

# Terminal 2 — Flask frontend (+ real-time feed)
python app.py
```
Open the SOC dashboard at **http://localhost:5000**, API docs at **http://localhost:8000/docs**.
No credentials are hardcoded. Register the first account at `/register` (granted `Admin`), or set `INITIAL_ADMIN_EMAIL` / `INITIAL_ADMIN_PASSWORD` to provision the initial administrator before startup.

### Docker
```bash
docker-compose up --build -d
```

### Fresh start / reset
```bash
# SQLite dev reset: stop the app and delete the instance DB, then restart.
# Tables are recreated and default admin re-seeded on FastAPI startup.
```

---

## 15. Testing & Quality Gates

```bash
# Full suite
.\venv\Scripts\python.exe -m pytest tests/ -q

# As CI runs it (isolated testing env)
$env:VSTD_ENV='testing'; .\venv\Scripts\python.exe -m pytest tests/ -q

# Static analysis (CI)
ruff check backend/
bandit -r backend/ -ll -ii
```

Coverage areas: SSRF/target validation, crypto, password policy (`test_security`), MITRE/risk
(`test_detection`), scanner registry/probing (`test_scanners`), API auth/health/`threat-actors`
(`test_api`), and adaptive learning (`test_learning`).

CI (`.github/workflows/ci.yml`) runs **Ruff → Bandit → pytest --cov** on push/PR.

---

## 16. Upgrade & Extension Guide ("Tools to Upgrade")

VSTD is built around extension seams — use these to upgrade it without rewrites.

### 16.1 Add a new scanner
1. Create `backend/scanners/<name>_scanner.py` subclassing `BaseScanner` with a unique `name`.
2. Return a `ScannerOutput` populated with `NormalizedFinding`s.
3. Register it in `backend/scanners/registry.py` (`self.register(MyScanner)`).
4. (Optional) Add a `Tool` row — the disarm/seed list in `backend/main.py` also seeds tool metadata.
The dispatcher (`services/scanner.py`) and API need no changes.

### 16.2 Add a detection rule
1. Append a `RuleDefinition` to `BUILTIN_RULES` in `backend/detection/rules.py`.
2. Implement its evaluation branch in `DetectionEngine.evaluate_scan_result` (or extend the data-driven path).
3. Map any new technique in `backend/detection/mitre.py`.

### 16.3 Tune risk scoring
Adjust the weight tables in `backend/risk/engine.py` (`sev_weights`, `crit_weights`, `conf_mult`, exposure).
The output contract (`factors`, `explanation`) stays the same.

### 16.4 Tune the learning model
Edit `_ESCALATION_TABLE` and `_derive_threat_level` in `backend/learning/engine.py` to change how quickly
repeat offenders escalate. Persisted profiles live in `threat_actors`; extend the model/schema/router to
add fields (e.g. geo, first-seen tool) — the learner only needs `identifier`, `tool`, `findings`.

### 16.5 Extend real-time streaming
Add more event types by emitting from `broadcast_threat_feed()` (or new background tasks) and subscribing in
`templates/dashboard.html`. For production scale, swap the in-process broadcaster for Redis-backed
message queues (`SocketIO(message_queue='redis://…')`) — `flask-socketio` supports this transparently.

### 16.6 Suggested roadmap upgrades
- Persist `ThreatActor` verdicts into a **watchlist/block-list** and auto-enrich new scans.
- Add **Alembic migrations** for the new `threat_actors` table for Postgres production (dev auto-creates).
- Feed `ThreatIndicator` (IOC) results back into the learner for cross-correlation.
- Add authentication to the Socket.IO namespace (`@socketio.on('connect')` token validation) before exposing
  the frontend beyond a trusted network.
- Containerize the scanner runs with strict resource limits and timeouts.

---

## 17. Security Posture

- **SSRF protection** — private/loopback/link-local/multicast/reserved IP and cloud-metadata blocking;
  hostname resolution is checked against the same rules.
- **RBAC** — server-side hierarchy `Admin > Analyst > Operator > Viewer` enforced by FastAPI dependencies.
- **Secrets** — Fernet-encrypted API keys; production startup refuses insecure defaults.
- **Tokens** — short-lived access JWTs (with `jti`, `iat`, `type`) + refresh tokens; account lockout on
  repeated failures.
- **Hardening** — security-headers middleware (CSP, XFO, XCTO, Referrer/Permissions-Policy, HSTS in prod),
  restricted CORS, per-IP rate limiting, command-injection-safe subprocess invocation (`shell=False`).
- **Auditing** — all auth/scan actions recorded with sensitive fields redacted.

---

## 18. Upgrade Log (Changes Applied)

| Area | Change | Files |
|---|---|---|
| **Learning** | New `ThreatActor` model + `AdaptiveThreatLearner` (learn from previous attackers, escalate repeat offenders). | `backend/models/threat_actor.py`, `backend/learning/engine.py`, `backend/learning/__init__.py` |
| **API** | New `/api/v1/threat-actors` endpoints + schema, registered in the app. | `backend/routers/threat_actors.py`, `backend/schemas/threat_actor.py`, `backend/main.py`, `backend/models/__init__.py`, `backend/schemas/__init__.py` |
| **Pipeline** | Scan persistence now learns from each observation and escalates repeat offenders; events embed attacker memory. | `backend/routers/scans.py` |
| **Real-time** | Socket.IO broadcaster streaming new events/incidents; live feed panel + toasts on the dashboard. | `app.py`, `templates/dashboard.html` |
| **Bug fix** | Private-IP scan targets were rejected under `VSTD_ENV=testing` (would fail CI); now allowed in dev **and** testing (metadata IPs still blocked). | `backend/security/target_validation.py` |
| **Tests** | Added learning unit tests and a `threat-actors` integration test. | `tests/unit/test_learning.py`, `tests/integration/test_api.py` |

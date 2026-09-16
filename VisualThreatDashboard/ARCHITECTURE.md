# VSTD Architecture Document

## Overview
VSTD is an enterprise defensive security operations platform built around a decoupled dual-tier web architecture:

1. **Flask Web Frontend (Port 5000):** Serves Jinja2 templates, handles session management, and communicates asynchronously with the API backend.
2. **FastAPI Backend (Port 8000):** Versioned REST API (`/api/v1/`) providing authentication, RBAC, modular scanning, threat detection, correlation, and audit logging.

## Core Services & Modules

```
backend/
├── config.py             # Centralized environment-based settings & secret validation
├── database.py           # SQLAlchemy 2.0 engine, pooling, and session management
├── auth.py               # JWT authentication, token rotation, account lockout
├── security/             # SSRF protection, rate limiting, security headers, RBAC
├── models/               # Domain ORM models (User, Asset, ScanJob, Finding, etc.)
├── schemas/              # Pydantic request/response schemas
├── scanners/             # BaseScanner interface and 7 modular scanners
├── detection/            # Threat detection engine and MITRE ATT&CK database
├── correlation/          # Event correlation and incident synthesis engine
├── risk/                 # Prioritized risk scoring engine (0-100)
├── workers/              # Async scan worker queue with concurrency limits
└── routers/              # Versioned API route handlers
```

## Data Flow
1. User requests scan via Scanner Console or API.
2. Target is validated against SSRF restrictions (`backend/security/target_validation.py`).
3. ScanJob is queued and dispatched to `backend/scanners/` via `backend/workers/scan_worker.py`.
4. Raw scanner outputs are normalized into `ScannerOutput` and `NormalizedFinding`.
5. Findings pass through `backend/detection/engine.py` for MITRE ATT&CK mapping (`T1046`, `T1059`, `T1190`, etc.).
6. `backend/risk/engine.py` computes an explainable 0-100 risk score based on CVSS, severity, asset criticality, and exposure.
7. `backend/correlation/engine.py` correlates security events into attack chains and opens security incidents.
8. Real-time updates push to the frontend SOC dashboard.

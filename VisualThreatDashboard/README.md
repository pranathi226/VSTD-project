# 🛡️ Visual Threat Detection Platform (VSTD) — SOC Operations Platform v2.0

An enterprise-grade, defensive Security Operations Center (SOC) platform for authorized asset discovery, threat intelligence enrichment, evidence-based attack classification (MITRE ATT&CK), risk prioritization, and real-time monitoring.

---

## 🏗 Architecture

```
                          ┌────────────────────────┐
                          │     Web Browser        │
                          └───────────┬────────────┘
                                      │ HTTPS / WebSocket
                                      ▼
                          ┌────────────────────────┐
                          │   Flask Web Frontend   │
                          │   (Port 5000)          │
                          └───────────┬────────────┘
                                      │ REST / JWT
                                      ▼
                          ┌────────────────────────┐
                          │     FastAPI API        │
                          │   (Port 8000)          │
                          └───────────┬────────────┘
                                      │
               ┌──────────────────────┼──────────────────────┐
               ▼                      ▼                      ▼
       ┌───────────────┐      ┌───────────────┐      ┌───────────────┐
       │ Scanner Engine│      │Threat Detection│      │ Event Engine  │
       │ (Modular)     │      │ Engine        │      │ & Correlation │
       └───────┬───────┘      └───────┬───────┘      └───────┬───────┘
               │                      │                      │
   ┌───┬───┬───┼───┬───┐          ┌───┴───┐                  │
   ▼   ▼   ▼   ▼   ▼   ▼          ▼       ▼                  ▼
 Nmap DNS TLS Port Web Host      MITRE   Rules          Correlation
                                ATT&CK                  Engine
               │                      │                      │
               └──────────────────────┼──────────────────────┘
                                      ▼
                          ┌────────────────────────┐
                          │ PostgreSQL / SQLite    │
                          │ (vstd_db)              │
                          └────────────────────────┘
```

---

## ⚡ Quick Start

### Prerequisites
- Python 3.10+
- PostgreSQL 13+ (optional — falls back to SQLite `instance/vstd.db`)
- Nmap (optional — for port & service version scanning)

### Manual Setup
```bash
# 1. Create virtual environment
python -m venv venv

# Linux/macOS
source venv/bin/activate
# Windows PowerShell
.\venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. Configure environment
cp .env.example .env

# 4. Start FastAPI Backend (Terminal 1)
uvicorn backend.main:app --host 127.0.0.1 --port 8000

# 5. Start Flask Frontend (Terminal 2)
python app.py
```

### Docker Deployment
```bash
docker-compose up --build -d
```

Access:
- **SOC Dashboard:** http://localhost:5000
- **FastAPI OpenAPI Docs:** http://localhost:8000/docs
- **Health Check:** http://localhost:8000/health/ready

Initial Administrator:
- No credentials are hardcoded. On first run, either register the first account at
  http://localhost:5000/register (it is granted the `Admin` role), or provision one
  non-interactively by setting `INITIAL_ADMIN_EMAIL` and `INITIAL_ADMIN_PASSWORD`
  (the password must satisfy the password policy) before starting the app.

---

## 🔒 Security Features

- **SSRF Protection:** Strict private IP, loopback, and metadata restriction filters on scan targets.
- **Role-Based Access Control (RBAC):** Server-side permission enforcement (`Admin`, `Analyst`, `Operator`, `Viewer`).
- **Encrypted API Keys:** AES-128-CBC (Fernet) encryption for third-party credentials.
- **Short-Lived JWT Tokens:** Short-lived access tokens with token rotation and account lockout throttling.
- **Command Injection Safeguards:** Safe subprocess invocation without shell interpolation.

---

## 🔍 Scanner Modules

| Module | Identifier | Capabilities |
|---|---|---|
| **Nmap** | `nmap` | Port scanning, service versioning, OS detection |
| **DNS** | `dns` | A, AAAA, MX, NS, TXT, SPF, DMARC inspection |
| **TLS** | `tls` | Certificate validity, expiration, cipher suites, HSTS |
| **Port** | `port` | Pure-Python async TCP port banner probing |
| **Web** | `web` | Security headers (CSP, HSTS, X-Frame-Options) |
| **Host** | `host` | Hardware, OS, running processes, anomaly detection |
| **VirusTotal** | `virustotal` | Reputation & threat intelligence lookups |

---

## 📜 Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — Architectural design and module interaction
- [SECURITY.md](SECURITY.md) — Defensive security posture and SSRF/RBAC controls
- [THREAT_MODEL.md](THREAT_MODEL.md) — Comprehensive threat model
- [API.md](API.md) — Versioned REST API documentation
- [SCANNERS.md](SCANNERS.md) — Scanner engine guide
- [URL_SCANNER.md](URL_SCANNER.md) — Advanced Multi-Tool URL Security Scanner (install, API, deploy, test results)
- [DETECTION_RULES.md](DETECTION_RULES.md) — Built-in threat detection rules
- [DEPLOYMENT.md](DEPLOYMENT.md) — Production deployment instructions
- [DEVELOPMENT.md](DEVELOPMENT.md) — Developer setup and testing guide

---

## ⚖️ Defensive Boundary & License

This is a **defensive cybersecurity platform** intended exclusively for authorized system assessment, security monitoring, and defensive analysis. Unauthorized scanning of external infrastructure is prohibited.

MIT License.

# VSTD REST API Documentation (v1)

Base URL: `http://localhost:8000/api/v1`

## Endpoints

### Authentication
- `POST /auth/register` — Register user
- `POST /auth/login` — Authenticate user and receive JWT access/refresh tokens
- `GET /auth/me` — Get current user profile

### Scans
- `POST /scans` — Start async scan job (`Operator`+)
- `GET /scans` — List scan history
- `GET /scans/{id}` — Get single scan status and output
- `POST /scans/{id}/cancel` — Cancel queued/running scan job

### Assets & Inventory
- `GET /assets` — List inventoried assets and exposed services
- `GET /assets/{id}` — Get single asset details

### Findings & Vulnerabilities
- `GET /findings` — List normalized security findings
- `GET /findings/{id}` — Get finding details with evidence and MITRE ATT&CK mapping

### Incidents
- `POST /incidents` — Create security incident (`Analyst`+)
- `GET /incidents` — List security incidents
- `PATCH /incidents/{id}` — Update incident status/notes (`Analyst`+)

### Audit Logs
- `GET /audit` — Stream application audit logs (`Admin` only)

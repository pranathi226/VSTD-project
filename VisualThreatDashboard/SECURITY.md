# Security Policy & Defensive Posture

## Security Controls Overview

### 1. SSRF Protection
- Target inputs are validated against RFC 1918 private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`), link-local (`169.254.0.0/16`), and cloud metadata IP endpoints (`169.254.169.254`).
- Hostnames are resolved via DNS prior to scan execution to prevent DNS rebinding attacks.

### 2. Server-Side Role-Based Access Control (RBAC)
- Role hierarchy: `Admin` > `Analyst` > `Operator` > `Viewer`.
- Authorization is strictly enforced server-side via FastAPI dependencies (`require_admin`, `require_analyst`, `require_operator`, `require_viewer`).

### 3. API Key & Secret Management
- API keys are encrypted at rest using AES-128-CBC (Fernet symmetric encryption derived via SHA-256).
- API keys are masked in responses (`abc1**********y456`) and redacted from logs.
- Hardcoded defaults trigger startup validation errors in production mode (`VSTD_ENV=production`).

### 4. Command Injection Prevention
- Subprocess scanners (such as Nmap) receive strict argument arrays without shell invocation (`shell=False`).
- Shell formatting and shell string concatenation are prohibited.

### 5. Rate Limiting & Lockout
- In-memory sliding window rate limiting throttles API calls and login attempts.
- Accounts are locked for 15 minutes after 5 consecutive failed login attempts.

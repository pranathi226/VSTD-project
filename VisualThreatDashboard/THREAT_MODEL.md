# VSTD Threat Model

## Threat Matrix

| Threat | Attack Surface | Impact | Likelihood | Mitigation | Residual Risk |
|---|---|---|---|---|---|
| **Command Injection** | Scanner Target Inputs | Critical | Low | Input regex sanitization, `shell=False` execution | Low |
| **SSRF / Internal Scan** | Scan Target Endpoints | High | Medium | IP range filtering, DNS resolution checks | Low |
| **API Key Theft** | Database / Logs | High | Low | Fernet AES encryption, key masking, log redaction | Low |
| **Unauthenticated Access** | API Endpoints | High | Low | Short-lived JWT tokens, header authorization | Low |
| **Privilege Escalation** | API Operations | High | Low | Server-side RBAC dependency checks | Low |
| **Brute Force Login** | Auth Endpoint | Medium | Medium | Rate limiting, account lockout throttling | Low |
| **XSS / Clickjacking** | Frontend UI | Medium | Low | CSP, `X-Frame-Options: DENY`, Jinja auto-escaping | Low |
| **DoS via Scan Abuse** | Job Queue | Medium | Medium | Async concurrency limits (Semaphore max 5) | Low |

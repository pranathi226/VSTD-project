# Detection Rules Catalog

## Built-In Detection Rules

| Rule ID | Rule Name | Severity | MITRE Technique | Description |
|---|---|---|---|---|
| **NET-001** | Possible Port Scan Activity | Medium | `T1046` | Multiple open ports exposed on a single host. |
| **AUTH-001** | Repeated Authentication Failures | High | `T1078` | Account lockout triggered by multiple failed logins. |
| **WEB-001** | Missing Security Headers | Low | `T1190` | Web application missing CSP or HSTS headers. |
| **TLS-001** | Expired/Weak TLS Certificate | High | `T1190` | Expired or misconfigured TLS certificate served on port 443. |

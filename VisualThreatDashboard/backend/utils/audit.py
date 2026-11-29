"""
Audit Logging Utility.
Records security events and actions to audit_logs table cleanly without logging sensitive data.
"""

from typing import Optional, Dict, Any
from sqlalchemy.orm import Session
from ..models.audit import AuditLog


def log_audit_event(
    db: Session,
    action: str,
    user_id: Optional[int] = None,
    user_email: Optional[str] = None,
    resource: Optional[str] = None,
    resource_id: Optional[str] = None,
    source_ip: Optional[str] = None,
    user_agent: Optional[str] = None,
    success: bool = True,
    request_id: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
):
    """
    Safely log an event to the audit_logs database table.
    Ensures sensitive fields like passwords, tokens, or API keys are stripped.
    """
    safe_details = details.copy() if details else {}

    # Strip sensitive keys if present
    for sensitive_key in ["password", "token", "access_token", "refresh_token", "key", "secret"]:
        if sensitive_key in safe_details:
            safe_details[sensitive_key] = "[REDACTED]"

    log_entry = AuditLog(
        user_id=user_id,
        user_email=user_email,
        action=action,
        resource=resource,
        resource_id=resource_id,
        source_ip=source_ip,
        user_agent=user_agent,
        success=success,
        request_id=request_id,
        details=safe_details,
    )

    try:
        db.add(log_entry)
        db.commit()
    except Exception as e:
        db.session.rollback() if hasattr(db, "session") else db.rollback()
        print(f"[AUDIT] Failed to record audit log: {e}")

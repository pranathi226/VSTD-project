"""
Security package — target validation, rate limiting, security headers, RBAC.
"""

from .target_validation import sanitize_and_validate_target, is_ip_private_or_restricted
from .rate_limiter import check_rate_limit, rate_limiter
from .headers import SecurityHeadersMiddleware
from .rbac import require_role, require_admin, require_analyst, require_operator, require_viewer

__all__ = [
    "sanitize_and_validate_target",
    "is_ip_private_or_restricted",
    "check_rate_limit",
    "rate_limiter",
    "SecurityHeadersMiddleware",
    "require_role",
    "require_admin",
    "require_analyst",
    "require_operator",
    "require_viewer",
]

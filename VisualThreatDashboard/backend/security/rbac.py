"""
Role-Based Access Control (RBAC) permissions & authorization dependencies.
"""

from typing import List, Callable
from fastapi import Depends, HTTPException, status

from ..models.user import User, UserRole
from ..auth import get_current_user

# Role Hierarchy matrix
# ADMIN > ANALYST > OPERATOR > VIEWER
ROLE_HIERARCHY = {
    UserRole.ADMIN: [UserRole.ADMIN, UserRole.ANALYST, UserRole.OPERATOR, UserRole.VIEWER],
    UserRole.ANALYST: [UserRole.ANALYST, UserRole.OPERATOR, UserRole.VIEWER],
    UserRole.OPERATOR: [UserRole.OPERATOR, UserRole.VIEWER],
    UserRole.VIEWER: [UserRole.VIEWER],
}


def require_role(allowed_roles: List[UserRole]) -> Callable:
    """FastAPI dependency to require one of the allowed roles (considering hierarchy)."""

    def role_checker(current_user: User = Depends(get_current_user)) -> User:
        user_effective_roles = ROLE_HIERARCHY.get(current_user.role, [])
        if not any(role in user_effective_roles for role in allowed_roles):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission denied. Required role: {[r.value for r in allowed_roles]}, user role: {current_user.role.value}",
            )
        return current_user

    return role_checker


# Convenient shortcuts
require_admin = require_role([UserRole.ADMIN])
require_analyst = require_role([UserRole.ANALYST])
require_operator = require_role([UserRole.OPERATOR])
require_viewer = require_role([UserRole.VIEWER])

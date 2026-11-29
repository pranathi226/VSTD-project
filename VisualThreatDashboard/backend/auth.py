"""
JWT authentication — token creation, verification, password hashing, and account lockout handling.
"""

import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple, Dict, Any

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from sqlalchemy.orm import Session
from werkzeug.security import generate_password_hash, check_password_hash

from .config import settings
from .database import get_db
from .models.user import User, UserRole

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")


# ── Password Policy Verification ──

def validate_password_strength(password: str) -> Tuple[bool, str]:
    """Validate password against complexity policies."""
    if len(password) < settings.PASSWORD_MIN_LENGTH:
        return False, f"Password must be at least {settings.PASSWORD_MIN_LENGTH} characters long."
    if settings.PASSWORD_REQUIRE_UPPERCASE and not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter."
    if settings.PASSWORD_REQUIRE_LOWERCASE and not re.search(r"[a-z]", password):
        return False, "Password must contain at least one lowercase letter."
    if settings.PASSWORD_REQUIRE_DIGIT and not re.search(r"\d", password):
        return False, "Password must contain at least one number."
    if settings.PASSWORD_REQUIRE_SPECIAL and not re.search(r"[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>/?]", password):
        return False, "Password must contain at least one special character."
    return True, "Password is valid."


# Explicit, salted KDF for stored credentials. PBKDF2-HMAC-SHA256 with a
# per-password random salt; the iteration count is encoded into the hash so it
# can be raised later without invalidating existing rows.
PASSWORD_HASH_METHOD = "pbkdf2:sha256:600000"
PASSWORD_SALT_LENGTH = 16


def hash_password(password: str) -> str:
    """Return a salted, one-way password digest suitable for persistence."""
    return generate_password_hash(
        password,
        method=PASSWORD_HASH_METHOD,
        salt_length=PASSWORD_SALT_LENGTH,
    )


def verify_password(plain: str, hashed: str) -> bool:
    """Constant-time comparison of a candidate password against a stored digest."""
    if not hashed:
        return False
    try:
        return check_password_hash(hashed, plain)
    except (ValueError, TypeError):
        # Unsupported or corrupted digest — never authenticate on error.
        return False


def _as_utc(value: Optional[datetime]) -> Optional[datetime]:
    """Normalise a stored datetime to timezone-aware UTC.

    PostgreSQL returns tz-aware values, but SQLite returns naive ones; without
    normalisation any comparison against an aware ``now`` would raise.
    """
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


# ── JWT Tokens ──

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    now = datetime.now(timezone.utc)
    expire = now + (expires_delta or timedelta(minutes=settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({
        "exp": expire,
        "iat": now,
        "jti": str(uuid.uuid4()),
        "type": "access",
    })
    return jwt.encode(to_encode, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)


def create_refresh_token(data: dict) -> str:
    to_encode = data.copy()
    now = datetime.now(timezone.utc)
    expire = now + timedelta(days=settings.JWT_REFRESH_TOKEN_EXPIRE_DAYS)
    to_encode.update({
        "exp": expire,
        "iat": now,
        "jti": str(uuid.uuid4()),
        "type": "refresh",
    })
    return jwt.encode(to_encode, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)


# ── Current User Dependency ──

def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Decode JWT access token and return active User."""
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired authentication credentials.",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM])
        if payload.get("type") != "access":
            raise credentials_exception
        user_id: Optional[int] = payload.get("user_id")
        if user_id is None:
            raise credentials_exception
    except JWTError:
        raise credentials_exception

    user = db.query(User).filter(User.id == user_id).first()
    if user is None or not user.is_active:
        raise credentials_exception

    # Check account lockout status
    locked_until = _as_utc(user.locked_until)
    if locked_until and locked_until > datetime.now(timezone.utc):
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail=f"Account locked until {locked_until.isoformat()}.",
        )

    return user


# ── Auth Services ──

def register_user_service(data, db: Session) -> Tuple[bool, str, Optional[User]]:
    """Register user with password policy check."""
    if data.password != data.confirm_password:
        return False, "Passwords do not match.", None

    valid, msg = validate_password_strength(data.password)
    if not valid:
        return False, msg, None

    existing = db.query(User).filter(User.email == data.email).first()
    if existing:
        return False, "Email address already registered.", None

    # First registered user becomes Admin, otherwise Analyst/User
    user_count = db.query(User).count()
    initial_role = UserRole.ADMIN if user_count == 0 else UserRole.ANALYST

    user = User(
        email=data.email,
        name=data.name,
        password_hash=hash_password(data.password),
        role=initial_role,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return True, "Registration successful.", user


def login_user_service(data, client_ip: str, db: Session) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
    """Authenticate user with lockout throttling."""
    user = db.query(User).filter(User.email == data.email).first()
    now = datetime.now(timezone.utc)

    if not user:
        return False, "Invalid email or password.", None

    if not user.is_active:
        return False, "Account is deactivated.", None

    # Check lockout
    locked_until = _as_utc(user.locked_until)
    if locked_until and locked_until > now:
        return False, f"Account locked due to failed attempts. Try again later.", None

    if not verify_password(data.password, user.password_hash):
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= settings.ACCOUNT_LOCKOUT_ATTEMPTS:
            user.locked_until = now + timedelta(minutes=settings.ACCOUNT_LOCKOUT_MINUTES)
            db.commit()
            return False, f"Account locked due to multiple failed login attempts.", None

        db.commit()
        return False, "Invalid email or password.", None

    # Successful login — reset lockouts
    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login = now
    user.last_login_ip = client_ip
    db.commit()

    token_data = {"user_id": user.id, "email": user.email, "role": user.role.value}
    access_token = create_access_token(token_data)
    refresh_token = create_refresh_token(token_data)

    return True, "Login successful.", {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "user": user,
    }

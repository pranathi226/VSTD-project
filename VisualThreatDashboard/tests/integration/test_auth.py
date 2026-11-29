"""
Integration tests for the secure authentication system.

These tests assert the security properties of the authentication
implementation across both tiers (FastAPI backend and Flask frontend):

  * credentials live only in the dedicated ``users`` table — never hardcoded
    in source and never embedded in a template;
  * passwords are persisted only as salted, iterated PBKDF2 digests;
  * authentication responses are hardened (no-store caching, security headers)
    and never echo credential material back to the client;
  * every login attempt is persisted to the audit trail;
  * repeated failures lock the account — exercising the naive/aware datetime
    normalisation required by SQLite.
"""

import pytest

from backend.auth import hash_password, verify_password
from backend.config import settings
from backend.models import AuditLog, User, UserRole
from backend.security.rate_limiter import rate_limiter

# A password that satisfies the configured complexity policy.
STRONG_PASSWORD = "Str0ng!Passw0rd"
EMAIL = "analyst@example.com"


@pytest.fixture(autouse=True)
def _reset_rate_limiter():
    """Isolate the module-level rate limiter between tests."""
    rate_limiter._requests.clear()
    yield
    rate_limiter._requests.clear()


def _register_payload(email: str = EMAIL, password: str = STRONG_PASSWORD) -> dict:
    return {
        "email": email,
        "name": "Test Analyst",
        "password": password,
        "confirm_password": password,
    }


# ── Password hashing & persistence ──

def test_api_registration_persists_only_a_salted_hash(client, db_session):
    """The API must store a salted KDF digest, never the plaintext password."""
    res = client.post("/api/v1/auth/register", json=_register_payload())
    assert res.status_code == 201
    assert res.json()["success"] is True

    user = db_session.query(User).filter(User.email == EMAIL).first()
    assert user is not None
    # The raw password is nowhere in the stored value.
    assert user.password_hash != STRONG_PASSWORD
    assert STRONG_PASSWORD not in user.password_hash
    # ...only an explicit, iterated PBKDF2-HMAC-SHA256 digest.
    assert user.password_hash.startswith("pbkdf2:sha256:600000$")
    assert verify_password(STRONG_PASSWORD, user.password_hash) is True
    assert verify_password("wrong-password", user.password_hash) is False


def test_api_login_returns_tokens_without_exposing_credentials(client, db_session):
    """A successful login returns tokens and a user object with no password."""
    client.post("/api/v1/auth/register", json=_register_payload())

    res = client.post(
        "/api/v1/auth/login",
        json={"email": EMAIL, "password": STRONG_PASSWORD},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["access_token"]
    assert body["refresh_token"]
    assert body["token_type"] == "bearer"
    # No credential material is echoed back to the client.
    assert STRONG_PASSWORD not in res.text
    assert "password" not in body["user"]


# ── Flask frontend authentication flow ──

def test_flask_registration_persists_hashed_credentials(flask_client, db_session):
    """The first account registered via the frontend is stored hashed as ADMIN."""
    res = flask_client.post(
        "/register",
        json={"name": "Front Analyst", "email": EMAIL.replace("analyst", "front"),
              "password": STRONG_PASSWORD, "confirm_password": STRONG_PASSWORD},
    )
    assert res.status_code == 200
    assert res.get_json()["success"] is True

    user = (
        db_session.query(User)
        .filter(User.email == EMAIL.replace("analyst", "front"))
        .first()
    )
    assert user is not None
    assert user.password_hash.startswith("pbkdf2:sha256:600000$")
    assert verify_password(STRONG_PASSWORD, user.password_hash)
    # First registered account is granted administrative privileges.
    assert user.role == UserRole.ADMIN


def test_flask_login_success_persists_record_and_audit(flask_client, db_session):
    """A valid login updates last-login metadata and writes an audit record."""
    db_session.add(
        User(
            email="ops@example.com",
            name="Ops",
            password_hash=hash_password(STRONG_PASSWORD),
            role=UserRole.ANALYST,
        )
    )
    db_session.commit()

    res = flask_client.post(
        "/login", json={"email": "ops@example.com", "password": STRONG_PASSWORD}
    )
    assert res.status_code == 200
    body = res.get_json()
    assert body["success"] is True
    assert body["redirect"] == "/dashboard"
    # The response never hands credential material back to the browser.
    assert STRONG_PASSWORD not in res.get_data(as_text=True)

    user = db_session.query(User).filter(User.email == "ops@example.com").first()
    assert user.last_login is not None
    assert user.failed_login_attempts == 0
    assert user.locked_until is None

    audit = (
        db_session.query(AuditLog)
        .filter(AuditLog.action == "LOGIN_SUCCESS")
        .first()
    )
    assert audit is not None
    assert audit.user_email == "ops@example.com"
    assert audit.success is True


def test_flask_login_failure_returns_401_and_audits(flask_client, db_session):
    """A bad password is rejected with 401 and persisted as a failure event."""
    db_session.add(
        User(
            email="ops2@example.com",
            name="Ops2",
            password_hash=hash_password(STRONG_PASSWORD),
            role=UserRole.ANALYST,
        )
    )
    db_session.commit()

    res = flask_client.post(
        "/login", json={"email": "ops2@example.com", "password": "definitely-wrong"}
    )
    assert res.status_code == 401
    assert res.get_json()["success"] is False
    assert "definitely-wrong" not in res.get_data(as_text=True)

    audit = (
        db_session.query(AuditLog)
        .filter(AuditLog.action == "LOGIN_FAILURE")
        .first()
    )
    assert audit is not None
    assert audit.success is False
    assert audit.user_email == "ops2@example.com"


def test_account_lockout_after_repeated_failures(flask_client, db_session):
    """Too many failures lock the account; even the correct password is refused.

    The lock check compares a stored (SQLite: naive) timestamp against the
    current aware UTC time, so this also guards the datetime normalisation.
    """
    db_session.add(
        User(
            email="lock@example.com",
            name="Lock",
            password_hash=hash_password(STRONG_PASSWORD),
            role=UserRole.ANALYST,
        )
    )
    db_session.commit()

    for _ in range(settings.ACCOUNT_LOCKOUT_ATTEMPTS):
        res = flask_client.post(
            "/login", json={"email": "lock@example.com", "password": "wrong-password"}
        )
        assert res.status_code == 401

    user = db_session.query(User).filter(User.email == "lock@example.com").first()
    db_session.refresh(user)
    assert user.locked_until is not None
    assert user.failed_login_attempts >= settings.ACCOUNT_LOCKOUT_ATTEMPTS

    # Correct credentials must still be refused while the lock is active.
    res = flask_client.post(
        "/login", json={"email": "lock@example.com", "password": STRONG_PASSWORD}
    )
    assert res.status_code == 401
    assert "locked" in res.get_json()["message"].lower()


# ── No client-side credential exposure ──

def test_login_page_source_exposes_no_credentials(flask_client):
    """The login page must not render any hardcoded identifier or password."""
    res = flask_client.get("/login")
    assert res.status_code == 200
    html = res.get_data(as_text=True)

    forbidden = [
        "Admin@1234",               # old hardcoded demo password
        "admin@threatdashboard.com",  # old hardcoded demo identifier
        "Demo credentials",          # old auto-fill helper panel
        "fillDemoCredentials",       # old auto-fill helper function
    ]
    for secret in forbidden:
        assert secret not in html, f"login page leaked: {secret!r}"

    # The credential inputs are never pre-populated with values.
    assert 'value="admin' not in html.lower()
    # The form still wires to the server-side auth endpoint.
    assert "fetch('/login'" in html


def test_auth_pages_are_hardened(flask_client):
    """Auth pages carry security headers and are never cached."""
    res = flask_client.get("/login")
    assert res.status_code == 200
    assert res.headers.get("Cache-Control") == "no-store"
    assert res.headers.get("X-Content-Type-Options") == "nosniff"
    assert res.headers.get("X-Frame-Options") == "DENY"

    reg = flask_client.get("/register")
    assert reg.status_code == 200
    assert reg.headers.get("Cache-Control") == "no-store"

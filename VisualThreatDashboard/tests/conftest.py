"""
Pytest configuration and test fixtures.
"""

import os
import sys
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# Run the suite under the dedicated testing profile (in-memory DB, background
# workers disabled). Set before importing the backend so ``backend.config``
# resolves TestingConfig; like CI, this keeps tests isolated from the live
# network and database.
os.environ.setdefault("VSTD_ENV", "testing")

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.config import settings
from backend.database import Base, get_db
from backend.main import app
from backend.models import User, UserRole
from backend.auth import hash_password, create_access_token

# In-memory SQLite for testing
SQLALCHEMY_TEST_DATABASE_URL = "sqlite:///:memory:"

engine = create_engine(
    SQLALCHEMY_TEST_DATABASE_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)

TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


@pytest.fixture(scope="function")
def db_session():
    """Create fresh database tables for each test."""
    Base.metadata.create_all(bind=engine)
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)


@pytest.fixture(scope="function")
def client(db_session):
    """FastAPI TestClient with overridden database dependency."""
    def _override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()


@pytest.fixture
def admin_user(db_session):
    """Create a test admin user."""
    user = User(
        email="admin@test.com",
        name="Admin Test",
        password_hash=hash_password("Admin@1234"),
        role=UserRole.ADMIN,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


@pytest.fixture
def admin_headers(admin_user):
    """Return Auth headers for admin user."""
    token = create_access_token({"user_id": admin_user.id, "email": admin_user.email, "role": admin_user.role.value})
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def flask_client(db_session):
    """
    Flask frontend test client bound to the isolated in-memory test database.

    The app opens its own sessions via ``SessionLocal``; we swap that factory for
    a proxy over the shared test session so routes read/write the same isolated
    database the assertions inspect.
    """
    import importlib

    flask_module = importlib.import_module("app")

    class _SharedSession:
        """Forwards to the shared test session but ignores close()."""

        def __init__(self, session):
            self._session = session

        def __getattr__(self, name):
            return getattr(self._session, name)

        def close(self):  # keep the shared session open for assertions
            pass

    original_factory = flask_module.SessionLocal
    original_cookie_secure = flask_module.app.config.get("SESSION_COOKIE_SECURE")

    flask_module.SessionLocal = lambda: _SharedSession(db_session)
    flask_module.app.config.update(TESTING=True, SESSION_COOKIE_SECURE=False)

    try:
        with flask_module.app.test_client() as client:
            yield client
    finally:
        flask_module.SessionLocal = original_factory
        flask_module.app.config["SESSION_COOKIE_SECURE"] = original_cookie_secure

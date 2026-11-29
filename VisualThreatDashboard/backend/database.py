"""
Database configuration — SQLAlchemy engine, session factory, and base model.

Supports PostgreSQL (production) with automatic SQLite fallback (development).
Uses modern DeclarativeBase and connection pooling.
"""

import os
from typing import Generator

from sqlalchemy import create_engine, text, event
from sqlalchemy.orm import DeclarativeBase, sessionmaker, Session
from sqlalchemy.pool import StaticPool

from .config import settings


class Base(DeclarativeBase):
    """Base class for all ORM models."""
    pass


def _try_postgres(url: str) -> bool:
    """Quick check if PostgreSQL is reachable."""
    try:
        eng = create_engine(url, pool_pre_ping=True)
        with eng.connect() as conn:
            conn.execute(text("SELECT 1"))
        eng.dispose()
        return True
    except Exception:
        return False


# ── Resolve database URL ──

DATABASE_URL = settings.DATABASE_URL

if DATABASE_URL.startswith("postgresql") and not _try_postgres(DATABASE_URL):
    _sqlite_path = settings.INSTANCE_DIR / "vstd.db"
    settings.INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
    DATABASE_URL = f"sqlite:///{_sqlite_path}"
    print(f"[DB] PostgreSQL unavailable — using SQLite: {_sqlite_path}")

# ── Engine configuration ──

_is_sqlite = DATABASE_URL.startswith("sqlite")

_engine_kwargs: dict = {"pool_pre_ping": True}

if _is_sqlite:
    _engine_kwargs["connect_args"] = {"check_same_thread": False}
    # Use StaticPool for SQLite to avoid threading issues
    _engine_kwargs["poolclass"] = StaticPool
else:
    # PostgreSQL connection pooling
    _engine_kwargs["pool_size"] = int(os.getenv("DB_POOL_SIZE", "10"))
    _engine_kwargs["max_overflow"] = int(os.getenv("DB_MAX_OVERFLOW", "20"))
    _engine_kwargs["pool_recycle"] = 3600

engine = create_engine(DATABASE_URL, **_engine_kwargs)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


# ── SQLite pragmas for safety ──

if _is_sqlite:
    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA busy_timeout=5000")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


# ── FastAPI dependency ──

def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency that yields a DB session and ensures cleanup."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

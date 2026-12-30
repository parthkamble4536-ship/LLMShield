"""Database engine, session management, and SQLite initialization hooks.

Features:
- Enforces `PRAGMA foreign_keys = ON` on every connection checkout.
- Sets `PRAGMA busy_timeout = 5000` to prevent transient concurrency errors.
- Sets `PRAGMA journal_mode = WAL` on file databases during initialization.
- Distinguishes file-based and in-memory databases cleanly.
- Supports both async and sync execution modes via SQLAlchemy 2.0.
"""

import sqlite3
from collections.abc import Generator
from pathlib import Path
from typing import Any
from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from backend.app.core.config import settings
from backend.app.core.logging import logger


class Base(DeclarativeBase):
    """Base declarative class for all SQLAlchemy 2.x models."""
    pass


@event.listens_for(Engine, "connect")
def configure_sqlite_connection(dbapi_connection: Any, connection_record: Any) -> None:
    """Connection listener enforcing SQLite pragmas for foreign keys and busy timeout."""
    # Only execute for sqlite3 connections
    if isinstance(dbapi_connection, sqlite3.Connection):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys = ON")
        cursor.execute(f"PRAGMA busy_timeout = {settings.DB_BUSY_TIMEOUT_MS}")
        cursor.close()


def init_sqlite_file_database(db_url: str | None = None) -> str:
    """Initialize a file-based SQLite database with Write-Ahead Logging (WAL) mode.

    Returns:
        The verified journal_mode string ('wal' for files, 'memory' for in-memory).
    """
    url = db_url or settings.DATABASE_SYNC_URL

    # In-memory databases do not support WAL mode
    if ":memory:" in url or "mode=memory" in url:
        logger.info("Initializing in-memory SQLite database (journal_mode=memory)")
        return "memory"

    # Extract file path
    db_path_str = url.replace("sqlite:///", "").replace("sqlite+aiosqlite:///", "")
    db_path = Path(db_path_str).resolve()
    db_path.parent.mkdir(parents=True, exist_ok=True)

    con = sqlite3.connect(str(db_path))
    try:
        con.execute("PRAGMA foreign_keys = ON")
        con.execute("PRAGMA journal_mode = WAL")
        con.execute("PRAGMA synchronous = NORMAL")
        cursor = con.execute("PRAGMA journal_mode")
        actual_mode = cursor.fetchone()[0].lower()
        if actual_mode != "wal":
            logger.warning(
                "SQLite journal_mode was not set to WAL",
                extra={"expected": "wal", "actual": actual_mode},
            )
        else:
            logger.info("SQLite initialized in WAL mode", extra={"path": str(db_path)})
        return actual_mode
    finally:
        con.close()


def _ensure_sqlite_parent_dir(url: str) -> None:
    """Ensure parent directory exists for SQLite file databases."""
    if "sqlite" in url and ":memory:" not in url and "mode=memory" not in url:
        cleaned = url.split("///")[-1]
        p = Path(cleaned).resolve()
        p.parent.mkdir(parents=True, exist_ok=True)


_ensure_sqlite_parent_dir(settings.DATABASE_SYNC_URL)
_ensure_sqlite_parent_dir(settings.DATABASE_URL)

# Synchronous engine (used by Alembic and sync test fixtures)
sync_engine = create_engine(
    settings.DATABASE_SYNC_URL,
    echo=settings.DB_ECHO,
    pool_pre_ping=True,
    future=True,
)

SyncSessionLocal = sessionmaker(
    bind=sync_engine,
    autocommit=False,
    autoflush=False,
    expire_on_commit=False,
)


def get_sync_db() -> Generator[Session, None, None]:
    """Dependency providing a transactional sync database session."""
    session = SyncSessionLocal()
    try:
        yield session
    finally:
        session.close()


# Async engine (initialized when an asynchronous driver is present, e.g. aiosqlite or asyncpg)
if any(driver in settings.DATABASE_URL for driver in ["+aiosqlite", "+asyncpg"]):
    async_engine = create_async_engine(
        settings.DATABASE_URL,
        echo=settings.DB_ECHO,
        pool_pre_ping=True,
        future=True,
    )
    AsyncSessionLocal = async_sessionmaker(
        bind=async_engine,
        class_=AsyncSession,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
else:
    async_engine = None
    AsyncSessionLocal = None


async def get_async_db():
    """Dependency providing an async database session."""
    if AsyncSessionLocal is None:
        raise RuntimeError(
            "Async database session is only available with an async driver (e.g., sqlite+aiosqlite or postgresql+asyncpg)."
        )
    async with AsyncSessionLocal() as session:
        yield session

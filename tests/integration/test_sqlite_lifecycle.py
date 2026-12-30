"""Integration tests for SQLite pragmas, WAL mode lifecycle, and concurrency settings."""

import sqlite3
import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from backend.app.db.models.tenant import Organization
from backend.app.db.models.target import Target


def test_sqlite_foreign_keys_enforced(in_memory_db: Session):
    """Verify PRAGMA foreign_keys = ON is active and rejects orphaned child records."""
    cursor = in_memory_db.execute(text("PRAGMA foreign_keys")).scalar()
    assert cursor == 1, "PRAGMA foreign_keys must be 1 (enabled)"

    # Attempt to insert a Target referencing a non-existent org_id
    orphan_target = Target(
        org_id="non-existent-org-uuid",
        name="Orphan Target",
        endpoint_url="https://api.example.com",
    )
    in_memory_db.add(orphan_target)
    with pytest.raises(IntegrityError):
        in_memory_db.commit()
    in_memory_db.rollback()


def test_sqlite_busy_timeout_configured(in_memory_db: Session):
    """Verify PRAGMA busy_timeout is set to 5000ms."""
    timeout = in_memory_db.execute(text("PRAGMA busy_timeout")).scalar()
    assert timeout == 5000, f"Expected busy_timeout 5000, got {timeout}"


def test_sqlite_file_db_wal_mode(temp_file_db: tuple[Session, str]):
    """Verify file-based database operates in Write-Ahead Logging (WAL) mode."""
    session, db_path = temp_file_db
    mode = session.execute(text("PRAGMA journal_mode")).scalar()
    assert str(mode).lower() == "wal", f"Expected file DB to operate in WAL mode, got {mode}"


def test_sqlite_in_memory_mode(in_memory_db: Session):
    """Verify in-memory database operates in memory journal mode without errors."""
    mode = in_memory_db.execute(text("PRAGMA journal_mode")).scalar()
    assert str(mode).lower() == "memory", f"Expected in-memory DB mode 'memory', got {mode}"


def test_engine_pool_pre_ping_enabled():
    """Regression (DEF-KALI-010): SQLAlchemy engines must enable pool_pre_ping for DB restart recovery."""
    from backend.app.db.session import sync_engine, async_engine
    assert sync_engine.pool._pre_ping is True
    if async_engine is not None:
        assert async_engine.sync_engine.pool._pre_ping is True

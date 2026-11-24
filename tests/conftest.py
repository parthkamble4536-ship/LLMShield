"""Global pytest fixtures for LLMShield test suite."""

import tempfile
import os
from collections.abc import Generator
import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from backend.app.db.session import Base, configure_sqlite_connection, init_sqlite_file_database
import backend.app.db.models  # noqa: F401
from backend.app.core.crypto import generate_ed25519_keypair


@pytest.fixture
def in_memory_db() -> Generator[Session, None, None]:
    """In-memory SQLite database session fixture with foreign key pragmas enabled."""
    engine = create_engine("sqlite:///:memory:", future=True)
    event.listen(engine, "connect", configure_sqlite_connection)
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    session = session_factory()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(engine)
        engine.dispose()


@pytest.fixture
def temp_file_db() -> Generator[tuple[Session, str], None, None]:
    """Temporary file-based SQLite database fixture initialized in WAL mode."""
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
        db_path = f.name

    db_url = f"sqlite:///{db_path}"
    actual_mode = init_sqlite_file_database(db_url)
    assert actual_mode == "wal", f"Expected WAL mode, got {actual_mode}"

    engine = create_engine(db_url, future=True)
    event.listen(engine, "connect", configure_sqlite_connection)
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    session = session_factory()

    try:
        yield session, db_path
    finally:
        session.close()
        engine.dispose()
        for ext in ["", "-wal", "-shm"]:
            p = db_path + ext
            if os.path.exists(p):
                try:
                    os.unlink(p)
                except Exception:
                    pass


@pytest.fixture
def ed25519_keypair():
    """Generate a fresh Ed25519 key pair for tests."""
    return generate_ed25519_keypair()

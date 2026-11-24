"""Unit tests for configuration management."""

from backend.app.core.config import Settings


def test_settings_defaults():
    s = Settings()
    assert s.APP_NAME.startswith("LLMShield")
    assert s.HOST == "127.0.0.1"
    assert s.PORT == 8000
    assert s.DB_BUSY_TIMEOUT_MS == 5000
    assert s.OUTBOUND_CONNECT_TIMEOUT_SECONDS == 15
    assert s.OUTBOUND_MAX_RESPONSE_BYTES == 2097152
    assert s.is_sqlite is True
    assert s.is_in_memory_sqlite is False


def test_sync_db_url_derivation():
    s = Settings(DATABASE_URL="sqlite+aiosqlite:///./data/test.db", DATABASE_SYNC_URL="")
    assert s.DATABASE_SYNC_URL == "sqlite:///./data/test.db"


def test_in_memory_sqlite_detection():
    s = Settings(DATABASE_SYNC_URL="sqlite:///:memory:")
    assert s.is_in_memory_sqlite is True


def test_data_and_keys_directories():
    s = Settings()
    assert s.data_dir.exists()
    assert s.keys_dir.exists()

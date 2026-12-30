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


def test_app_env_fallback_and_demo_accounts_gating(monkeypatch):
    """Verify legacy APP_ENV fallback and strict demo account production gating."""
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    monkeypatch.setenv("APP_ENV", "production")
    s_prod = Settings(_env_file=None)
    assert s_prod.ENVIRONMENT == "production"
    assert s_prod.demo_accounts_enabled is False

    s_prod_demo = Settings(_env_file=None, ENVIRONMENT="production", ENABLE_DEMO_ACCOUNTS=True)
    assert s_prod_demo.demo_accounts_enabled is True

    s_dev = Settings(_env_file=None, ENVIRONMENT="development")
    assert s_dev.demo_accounts_enabled is True

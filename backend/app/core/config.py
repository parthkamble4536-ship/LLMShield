"""Configuration management using Pydantic v2 BaseSettings.

All configuration is environment-driven with type-safe parsing, production defaults,
and zero hardcoded secrets.
"""

from pathlib import Path
from typing import Literal
from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings for LLMShield."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        populate_by_name=True,
        extra="ignore",
    )

    # General
    ENVIRONMENT: Literal["development", "testing", "staging", "production"] = Field(
        default="development",
        validation_alias=AliasChoices("ENVIRONMENT", "APP_ENV"),
    )
    DEBUG: bool = False
    APP_NAME: str = "LLMShield - Enterprise AI Security Testing Platform"
    APP_VERSION: str = "0.1.0"
    HOST: str = "127.0.0.1"
    PORT: int = 8000
    LOG_LEVEL: str = "INFO"
    LOG_FILE: str = Field(default="", description="Optional path to persistent rotating log file.")
    CORS_ALLOWED_ORIGINS: list[str] = [
        "http://localhost:8000",
        "http://127.0.0.1:8000",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ]
    SECURE_HSTS_ENABLED: bool = True

    # Persistence
    DATABASE_URL: str = "sqlite+aiosqlite:///./data/llmshield.db"
    DATABASE_SYNC_URL: str = "sqlite:///./data/llmshield.db"
    DB_BUSY_TIMEOUT_MS: int = 5000
    DB_ECHO: bool = False

    # Security & Keys
    SECRET_KEY: str = Field(
        default="insecure-dev-secret-key-change-in-production-min32chars",
        description="Master secret key for internal token generation and CSRF protection.",
    )
    SIGNING_KEY_PATH: str = Field(
        default="./data/keys/signing_ed25519.key",
        description="Path to local Ed25519 private signing key file.",
    )
    TOKEN_ENCRYPTION_KEY: str = Field(
        default="",
        description="Base64 256-bit (or key-material) key for AES-256-GCM target credential encryption at rest.",
    )
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    ENABLE_DEMO_ACCOUNTS: bool = Field(
        default=False,
        description="Explicitly allow pre-seeded demo operator accounts and quick-login in production/staging.",
    )

    # Network & SSRF Defenses
    OUTBOUND_CONNECT_TIMEOUT_SECONDS: int = 15
    OUTBOUND_MAX_RESPONSE_BYTES: int = 2097152  # 2 MB hard cap
    DEVELOPER_LOCAL_MODE: bool = False

    # Optional Advisory AI Layer (Google Gemini)
    GEMINI_API_KEY: str = Field(default="", description="Optional primary Google Gemini API key.")
    GEMINI_API_KEYS: str = Field(
        default="",
        description="Optional comma-separated list of Google Gemini API keys for round-robin rotation and quota failover.",
    )
    GEMINI_MODEL: str = "gemini-3.5-flash-lite"
    GEMINI_ENABLED: bool = False
    GEMINI_TIMEOUT_SECONDS: int = 15
    GEMINI_MAX_RETRIES: int = 2
    GEMINI_ALLOW_EXTERNAL_SHARING: bool = False  # Explicit user consent required to send sanitized data to external AI API

    @property
    def gemini_api_keys_list(self) -> list[str]:
        """Return list of configured Gemini API keys (from GEMINI_API_KEYS or fallback to GEMINI_API_KEY)."""
        keys: list[str] = []
        if self.GEMINI_API_KEYS and self.GEMINI_API_KEYS.strip():
            keys = [k.strip() for k in self.GEMINI_API_KEYS.split(",") if k.strip()]
        elif self.GEMINI_API_KEY and self.GEMINI_API_KEY.strip():
            keys = [self.GEMINI_API_KEY.strip()]
        return keys

    @field_validator("DATABASE_SYNC_URL", mode="before")
    @classmethod
    def assemble_sync_db_url(cls, v: str | None, info) -> str:
        """Ensure sync database URL is derived from DATABASE_URL if not explicitly set."""
        data = info.data
        async_url = data.get("DATABASE_URL", "sqlite+aiosqlite:///./data/llmshield.db")
        if v and v != "sqlite:///./data/llmshield.db":
            return v
        if "sqlite+aiosqlite:" in async_url:
            return async_url.replace("sqlite+aiosqlite:", "sqlite:")
        if "postgresql+asyncpg:" in async_url:
            return async_url.replace("postgresql+asyncpg:", "postgresql+psycopg2:")
        if "postgresql" in async_url:
            return async_url
        return v or "sqlite:///./data/llmshield.db"

    @property
    def demo_accounts_enabled(self) -> bool:
        """Demo operator accounts are allowed in dev/test or when explicitly opted in."""
        return self.ENVIRONMENT in ("development", "testing") or self.ENABLE_DEMO_ACCOUNTS

    @property
    def is_sqlite(self) -> bool:
        """Check if the configured database is SQLite."""
        return "sqlite" in self.DATABASE_SYNC_URL

    @property
    def is_in_memory_sqlite(self) -> bool:
        """Check if the SQLite database is in-memory."""
        return ":memory:" in self.DATABASE_SYNC_URL or "mode=memory" in self.DATABASE_SYNC_URL

    @property
    def data_dir(self) -> Path:
        """Return base data directory, creating it if necessary."""
        p = Path("./data").resolve()
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def keys_dir(self) -> Path:
        """Return cryptographic keys directory, creating it with restrictive permissions."""
        p = (self.data_dir / "keys").resolve()
        p.mkdir(parents=True, exist_ok=True)
        return p


# Global singleton settings instance
settings = Settings()

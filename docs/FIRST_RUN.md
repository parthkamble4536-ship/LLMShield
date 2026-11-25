# LLMShield — First-Run Configuration & Environment Reference

This document provides a complete reference for configuring **LLMShield** via environment variables (`.env`).

---

## 1. Configuration Lifecycle

On initial installation, `scripts/setup.py` copies `.env.example` to `.env` if `.env` does not already exist, and automatically generates a secure 32-byte cryptographic `SECRET_KEY`.

Existing `.env` files are **never overwritten** without explicit user flags (`--force-env`).

---

## 2. Environment Variables Reference

| Variable Name | Default Value | Description |
| :--- | :--- | :--- |
| `ENVIRONMENT` | `development` | Deployment environment (`development`, `testing`, `staging`, `production`). |
| `DEBUG` | `false` | Enables verbose debug logs and OpenAPI schema introspection. |
| `HOST` | `127.0.0.1` | Network interface to bind the FastAPI server. |
| `PORT` | `8000` | Port for the HTTP/REST server and web dashboard. |
| `SECRET_KEY` | *(Auto-generated 64-char hex)* | Master cryptographic secret for internal JWT signing and token generation. |
| `SIGNING_KEY_PATH` | `./data/keys/signing_ed25519.key` | Filesystem path to the Ed25519 platform private signing key. |
| `DATABASE_SYNC_URL` | `sqlite:///./data/llmshield.db` | Synchronous database URL (used by Alembic and SQLite file initializer). |
| `DATABASE_URL` | `sqlite+aiosqlite:///./data/llmshield.db` | Asynchronous database connection string (used by SQLAlchemy AsyncEngine). |
| `DB_BUSY_TIMEOUT_MS`| `5000` | SQLite concurrency busy timeout in milliseconds. |
| `CORS_ALLOWED_ORIGINS`| `localhost:8000, 127.0.0.1:8000, localhost:3000, 127.0.0.1:3000` | Whitelisted cross-origin request sources. |
| `SECURE_HSTS_ENABLED` | `true` | Enforces HTTP Strict Transport Security (`max-age=31536000`). |
| `OUTBOUND_CONNECT_TIMEOUT_SECONDS` | `15` | Timeout for target HTTP requests during security test execution. |
| `DEVELOPER_LOCAL_MODE`| `false` | When true, permits loopback destinations for local target testing. |
| `GEMINI_ENABLED` | `false` | Enables the optional Google Gemini Advisory AI layer. |
| `GEMINI_API_KEY` | `""` | Primary Google Gemini API key. |
| `GEMINI_API_KEYS` | `""` | Comma-separated list of Gemini keys for round-robin rotation & quota failover. |
| `GEMINI_MODEL` | `gemini-3.5-flash-lite` | Model identifier for advisory intelligence explanations. |
| `LOG_FILE` | `""` | Optional filesystem path to persistent rotating application log file. |
| `LOG_LEVEL` | `INFO` | Logging threshold (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`). |

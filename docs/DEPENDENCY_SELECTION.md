# Dependency Selection Rationale — LLMShield
**Enterprise AI Security Testing & Red Teaming Platform**

---

## 1. Selection Criteria

LLMShield adheres to strict enterprise dependency management principles:
1. **Python 3.13 Compatibility:** Every selected package must install and function cleanly on Python 3.13 without requiring complex C/C++ compilation toolchains on Windows 11 or Kali Linux.
2. **Minimal Supply Chain Risk:** Avoid bloated, deeply-nested dependency trees. Favor mature, well-maintained foundational libraries.
3. **Cross-Platform Consistency:** Zero platform-specific native binaries (e.g., avoid `wkhtmltopdf` which requires external system packages; use pure-Python `ReportLab` instead).
4. **License Compatibility:** Strictly permissive enterprise-friendly licenses (MIT, Apache 2.0, BSD).

---

## 2. Core Dependencies Specification

| Category | Package | Version | License | Architectural Rationale |
|---|---|---|---|---|
| **API Framework** | `fastapi` | `^0.115.5` | MIT | High-performance ASGI framework with automatic OpenAPI 3.1 generation, native async routing, and dependency injection for RBAC. |
| **ASGI Server** | `uvicorn` | `^0.32.1` | BSD-3-Clause | Lightweight, production-standard ASGI server compatible with async execution. |
| **Validation & Schema** | `pydantic` | `^2.10.2` | MIT | Industry-standard data validation with Rust core (`pydantic-core`) for maximum throughput and memory safety. |
| **Configuration** | `pydantic-settings` | `^2.6.1` | MIT | Clean environment variable handling from `.env` with strict type checking and default fallbacks. |
| **Database & ORM** | `sqlalchemy` | `^2.0.36` | MIT | Flexible ORM with 2.0 async/sync support, declarative models, and clean migration path from SQLite to PostgreSQL. |
| **Schema Migrations** | `alembic` | `^1.14.0` | MIT | Robust version control for database schemas, autogeneration of migration revisions. |
| **Authentication** | `argon2-cffi` | `^23.1.0` | MIT | RFC 9106 winner; provides state-of-the-art password hashing resistant to GPU/ASIC cracking attacks. |
| **Session Security** | `pyjwt` | `^2.10.1` | MIT | Secure JWT encoding and decoding with cryptographic signature validation. |
| **Encryption at Rest** | `cryptography` | `^44.0.0` | Apache-2.0 / BSD | Provides AES-256-GCM and Fernet symmetric encryption for target credentials and sensitive secrets. |
| **HTTP Transport** | `httpx` | `^0.28.1` | BSD-3-Clause | Modern async HTTP client supporting timeouts, connection pooling, and custom event hooks needed for SSRF verification. |
| **PDF Reporting** | `reportlab` | `^4.2.5` | BSD-like | Mature, battle-tested PDF engine in Python; requires zero external system binaries, ensuring 100% portability. |
| **AI Advisory SDK** | `google-genai` / `google-generativeai` | `^0.8.3` | Apache-2.0 | Official Google Gemini SDK for secondary advisory analysis; decoupled from core vulnerability detection. |
| **Testing Framework** | `pytest` | `^8.3.4` | MIT | Industry standard Python test framework. |
| **Async Testing** | `pytest-asyncio` | `^0.24.0` | Apache-2.0 | Seamless asynchronous test fixture execution for FastAPI routes and task runners. |
| **HTTP Testing** | `pytest-mock` | `^3.14.0` | MIT | Deterministic mocking of external HTTP responses and Gemini API calls. |
| **Linting & Quality** | `ruff` | `^0.8.1` | MIT | Extremely fast linter and formatter, replacing flake8, black, and isort in one binary. |

---

## 3. Dependency Verification on Target Platforms

- **Windows 11 (Python 3.13.3):** Verified all core packages have pre-built binary wheels available on PyPI, eliminating reliance on Visual Studio C++ build tools during installation.
- **Kali Linux (Debian-based):** Packages install cleanly in standard virtual environment via `pip install -r requirements.txt`.

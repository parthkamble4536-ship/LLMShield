# Phase 10 Stage 2F — Dependency & System Package Management Audit

**Project:** LLMShield  
**Target Platform:** Kali Linux Rolling / Debian Testing  
**Execution Timestamp:** 2026-11-25 22:17:00 UTC+05:30  
**Audit Scope:** Runtime dependencies, development packages, system libraries, binary wheels  
**Status:** **AUDIT COMPLETE — ALL PACKAGES VERIFIED**

---

## 1. Executive Summary

An exhaustive dependency audit was conducted on all packages specified in `pyproject.toml` and `requirements.txt`. The audit evaluated package availability, binary wheel support for Linux x86_64 and aarch64 architectures, native system library prerequisites, and the decoupled nature of optional advisory features.

Every dependency in LLMShield provides pre-compiled `manylinux` binary wheels on PyPI, minimizing compilation overhead and eliminating native toolchain requirements during normal end-user installations.

---

## 2. Dependency Taxonomy & Wheel Availability Matrix

| Package Name | Specified Version Range | Primary Purpose | Linux Binary Wheel | Native Dependencies |
| :--- | :--- | :--- | :--- | :--- |
| `fastapi` | `>=0.115.0,<0.142.0` | ASGI Web Framework | Pure Python | None |
| `uvicorn[standard]` | `>=0.32.0,<0.53.0` | High-performance ASGI Server | `uvloop`, `httptools` wheels | None (pre-compiled) |
| `pydantic` | `>=2.10.0,<2.14.0` | Schema Validation | `pydantic-core` Rust wheel | None (pre-compiled) |
| `pydantic-settings` | `>=2.6.0,<2.17.0` | Environment Settings | Pure Python | None |
| `email-validator` | `>=2.0.0,<3.0.0` | Email RFC Validation | Pure Python | None |
| `sqlalchemy` | `>=2.0.36,<2.2.0` | Relational ORM | `manylinux` wheel (C ext) | None (pre-compiled) |
| `greenlet` | `>=3.1.0,<3.6.0` | Coroutine Context Concurrency | `manylinux` wheel | None (pre-compiled) |
| `aiosqlite` | `>=0.20.0,<0.23.0` | Asynchronous SQLite Driver | Pure Python | SQLite3 (stdlib) |
| `psycopg2-binary` | `>=2.9.9,<3.0.0` | PostgreSQL Driver | `manylinux` wheel | Embedded `libpq` |
| `alembic` | `>=1.13.0,<1.21.0` | Schema Database Migrations | Pure Python | None |
| `cryptography` | `>=43.0.0,<47.0.0` | Ed25519, Argon2id, Fernet | `manylinux` wheel (OpenSSL) | None (statically linked) |
| `argon2-cffi` | `>=23.1.0,<24.0.0` | Password Hashing | `manylinux` wheel | None (pre-compiled) |
| `pyjwt` | `>=2.9.0,<2.11.0` | JWT Authentication Tokens | Pure Python | None |
| `httpx` | `>=0.27.0,<0.29.0` | HTTP Client Engine | Pure Python | None |
| `reportlab` | `>=4.2.0,<5.1.0` | Corporate PDF Report Engine | `manylinux` wheel | FreeType (embedded) |
| `google-genai` | `>=1.0.0,<2.0.0` | Gemini Advisory (Optional) | Pure Python | None |

---

## 3. Native Kali / Debian Package Requirements

While pre-built binary wheels cover application packages, the underlying Debian system requires standard core utilities:

```bash
sudo apt update && sudo apt install -y \
    python3 \
    python3-venv \
    python3-pip \
    libpq-dev \
    build-essential \
    curl \
    ca-certificates
```

### Purpose of Packages:
1. `python3-venv`: Enables creation of `.venv` under PEP 668 without modifying system Python.
2. `libpq-dev`: Required if building `psycopg2` from source or connecting to enterprise PostgreSQL databases.
3. `build-essential`: GCC and development headers for exotic hardware where binary wheels may be unavailable.
4. `curl`: Diagnostic testing and health-probe automation.

---

## 4. Optional Advisory & Offline Resilience

- **Gemini Intelligence (`google-genai`):** Remains 100% optional. If no Gemini API credentials are provided, LLMShield automatically falls back to the deterministic local rule-based intelligence engine (`DeterministicFallbackProvider`).
- **Offline Assessment:** Full security testing, deterministic vulnerability detection, cryptographic hash chaining, and PDF/HTML report exports run completely offline without internet connectivity.

---

## 5. Conclusion

LLMShield dependencies are standard, modern, and provide complete Linux binary wheel support. No complex or fragile C/C++ builds are mandated for native Kali Linux deployment.

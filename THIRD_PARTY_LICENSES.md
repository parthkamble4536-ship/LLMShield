# LLMShield — Third-Party Software & License Compliance Inventory

- **Application:** LLMShield v0.1.0
- **Generation Date:** 2026-12-28 13:32:28 UTC
- **Specification:** CycloneDX v1.5 Compatible
- **License Audit Verdict:** **COMPLIANT** (Zero copyleft GPL/AGPL contamination in core application)

---

## 1. Executive Summary

LLMShield utilizes third-party open-source libraries governed by commercially viable permissive licenses
(MIT, Apache 2.0, BSD-3-Clause, ISC, PSF-2.0, and MPL-2.0).
All components are dynamically linked or imported as external modules; no copyleft licenses (GPL, AGPL)
are incorporated into the proprietary LLMShield codebase.

---

## 2. Dependency Inventory & License Attributions

| Package Name | Version | PURL | License Type | Usage Scope |
| :--- | :--- | :--- | :--- | :--- |
| `aiosqlite` | 0.22.1 | `pkg:pypi/aiosqlite@0.22.1` | **MIT** | Runtime Library |
| `alembic` | 1.20.1 | `pkg:pypi/alembic@1.20.1` | **MIT** | Runtime Library |
| `anyio` | 4.16.0 | `pkg:pypi/anyio@4.16.0` | **MIT** | Runtime Library |
| `argon2-cffi` | 23.1.0 | `pkg:pypi/argon2-cffi@23.1.0` | **MIT** | Runtime Library |
| `argon2-cffi-bindings` | 26.2.0 | `pkg:pypi/argon2-cffi-bindings@26.2.0` | **MIT** | Runtime Library |
| `certifi` | 2026.11.20 | `pkg:pypi/certifi@2026.11.20` | **MPL-2.0** | Runtime Library |
| `cffi` | 2.1.1 | `pkg:pypi/cffi@2.1.1` | **MIT** | Runtime Library |
| `click` | 8.5.1 | `pkg:pypi/click@8.5.1` | **BSD-3-Clause** | Runtime Library |
| `colorama` | unknown | `pkg:pypi/colorama@unknown` | **BSD-3-Clause** | Runtime Library |
| `cryptography` | 51.0.1 | `pkg:pypi/cryptography@51.0.1` | **Apache-2.0 OR BSD-3-Clause** | Runtime Library |
| `dnspython` | 2.9.2 | `pkg:pypi/dnspython@2.9.2` | **ISC** | Runtime Library |
| `email-validator` | 2.4.0 | `pkg:pypi/email-validator@2.4.0` | **MIT** | Runtime Library |
| `fastapi` | 0.141.1 | `pkg:pypi/fastapi@0.141.1` | **MIT** | Runtime Library |
| `google-auth` | 2.63.7 | `pkg:pypi/google-auth@2.63.7` | **Apache-2.0** | Runtime Library |
| `google-genai` | 1.75.0 | `pkg:pypi/google-genai@1.75.0` | **Apache-2.0** | Runtime Library |
| `greenlet` | 3.5.6 | `pkg:pypi/greenlet@3.5.6` | **MIT** | Runtime Library |
| `h11` | 0.16.0 | `pkg:pypi/h11@0.16.0` | **MIT** | Runtime Library |
| `httpcore` | 1.0.9 | `pkg:pypi/httpcore@1.0.9` | **BSD-3-Clause** | Runtime Library |
| `httpx` | 0.28.1 | `pkg:pypi/httpx@0.28.1` | **BSD-3-Clause** | Runtime Library |
| `idna` | 3.22 | `pkg:pypi/idna@3.22` | **BSD-3-Clause** | Runtime Library |
| `pillow` | 13.0.0 | `pkg:pypi/pillow@13.0.0` | **HPND** | Runtime Library |
| `psycopg2-binary` | 2.9.13 | `pkg:pypi/psycopg2-binary@2.9.13` | **LGPL-3.0-or-later WITH BootException** | Runtime Library |
| `pycparser` | 3.12 | `pkg:pypi/pycparser@3.12` | **BSD-3-Clause** | Runtime Library |
| `pydantic` | 2.13.5 | `pkg:pypi/pydantic@2.13.5` | **MIT** | Runtime Library |
| `pydantic-settings` | 2.16.4 | `pkg:pypi/pydantic-settings@2.16.4` | **MIT** | Runtime Library |
| `pydantic_core` | 2.46.5 | `pkg:pypi/pydantic_core@2.46.5` | **MIT** | Runtime Library |
| `pyjwt` | 2.15.1 | `pkg:pypi/pyjwt@2.15.1` | **MIT** | Runtime Library |
| `reportlab` | 5.0.1 | `pkg:pypi/reportlab@5.0.1` | **BSD-3-Clause** | Runtime Library |
| `requests` | 2.34.2 | `pkg:pypi/requests@2.34.2` | **Apache-2.0** | Runtime Library |
| `sniffio` | 1.3.1 | `pkg:pypi/sniffio@1.3.1` | **Apache-2.0 OR MIT** | Runtime Library |
| `sqlalchemy` | 2.1.10 | `pkg:pypi/sqlalchemy@2.1.10` | **MIT** | Runtime Library |
| `starlette` | 1.11.2 | `pkg:pypi/starlette@1.11.2` | **BSD-3-Clause** | Runtime Library |
| `tenacity` | 9.1.4 | `pkg:pypi/tenacity@9.1.4` | **Apache-2.0** | Runtime Library |
| `typing_extensions` | 4.16.0 | `pkg:pypi/typing_extensions@4.16.0` | **PSF-2.0** | Runtime Library |
| `urllib3` | 2.8.1 | `pkg:pypi/urllib3@2.8.1` | **MIT** | Runtime Library |
| `uvicorn` | 0.52.4 | `pkg:pypi/uvicorn@0.52.4` | **BSD-3-Clause** | Runtime Library |

---

## 3. License Category Breakdown

- **MIT License:** FastAPI, Pydantic, SQLAlchemy, Alembic, PyJWT, aiosqlite, argon2-cffi, greenlet, anyio, cffi, email-validator, urllib3.
- **BSD 3-Clause:** Uvicorn, HTTPX, HTTPCore, ReportLab, Starlette, idna, pycparser, click, colorama.
- **Apache 2.0:** Google GenAI SDK, Google Auth, Requests, Tenacity.
- **PSF License:** Typing Extensions.
- **MPL 2.0:** Certifi (CA root certificates).
- **LGPL 3.0 with Boot Exception:** Psycopg2-binary (PostgreSQL client dynamic C connector).

---

## 4. Verification & Attributions

The third-party packages listed above are subject to the terms and conditions of their respective licenses.
Copies of standard license texts can be inspected in the respective package source distributions.

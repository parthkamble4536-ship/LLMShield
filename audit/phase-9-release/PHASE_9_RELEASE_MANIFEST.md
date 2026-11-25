# LLMShield Phase 9 Release Manifest
## Software Bill of Materials, Component Attributions & Cryptographic Manifest

**Milestone:** Phase 9  
**Product Version:** `0.1.0`  
**Release Date:** November 2026  
**SBOM Specification:** CycloneDX v1.5 JSON (`sbom.json`)  

---

## 1. Distribution Archives

| Archive Name | Size (Bytes) | SHA-256 Checksum |
|---|---:|---|
| `llmshield-0.1.0.tar.gz` | ~680 KB | `e97a3e7b43a5d130f85bb458784ba485afdb4e3ed2e548673709760e5935ecf9` |
| `llmshield-0.1.0.zip` | ~750 KB | `4f4a9d6a7e20c19be3fb4f0332c3dd759ac6203012f9986e9215f72dab659a3e` |

---

## 2. Software Bill of Materials (SBOM) Summary

Cataloged in `sbom.json` under CycloneDX v1.5 specification:
- **Total Components:** 36 third-party libraries.
- **Component Breakdown:**
  - Web & API: `fastapi` (0.115.6), `starlette` (0.41.3), `uvicorn` (0.34.0), `anyio` (4.16.0), `httpx` (0.28.1).
  - Validation & Settings: `pydantic` (2.10.4), `pydantic-core` (2.27.2), `pydantic-settings` (2.7.0), `email-validator` (2.2.0).
  - Database & Migrations: `sqlalchemy` (2.0.36), `alembic` (1.14.0), `aiosqlite` (0.20.0), `psycopg2-binary` (2.9.10), `greenlet` (3.1.1).
  - Cryptography & Security: `cryptography` (44.0.0), `argon2-cffi` (23.1.0), `argon2-cffi-bindings` (21.2.0), `pyjwt` (2.10.1).
  - Reporting & Data Viz: `reportlab` (4.2.5), `matplotlib` (3.10.0), `numpy` (2.2.1), `pillow` (11.0.0).
  - CLI & Utilities: `click` (8.1.8), `colorama` (0.4.6).

---

## 3. Third-Party Licenses Compliance

All 36 dependencies have been audited in `THIRD_PARTY_LICENSES.md`:
- **Permissive Licenses Only:** MIT (23), BSD-3-Clause (8), Apache-2.0 (4), PSF-2.0 (1).
- **Copyleft Audit:** Zero GPL, AGPL, or restrictive copyleft components exist in the LLMShield core application.
- **Commercial Use:** 100% suitable for enterprise commercial deployment and distribution.

# LLMShield — Native Kali Linux Acceptance Report

**Report Date:** 2026-12-28  
**Host Platform:** Kali GNU/Linux Rolling `2026.4` (`7.3.7+kali.3-amd64`, `x86_64`)  
**Python Runtime:** `Python 3.14.11`  
**Baseline Commit:** `9711082fc2c96e39cb5ed864e333f1af12400fdd` (`main`)  

---

## 1. Executive Summary

LLMShield was independently cloned, installed, configured, tested end-to-end, hardened, and verified natively on Kali GNU/Linux Rolling (`2026.4`, `Python 3.14.11`). Ten genuine platform, packaging, authorization, adapter, reporting, and frontend defects (`DEF-KALI-001` through `DEF-KALI-010`) discovered during live execution and static analysis were remediated, covered by regression tests, and re-verified across CLI, API, SQLite WAL, Playwright Chromium browser workflows, Ghostscript-rendered PDFs, backup/restore drills, and Linux Docker Compose.

---

## 2. Gate Verification Summary

| Gate | Scope | Outcome | Evidence |
| :--- | :--- | :--- | :--- |
| **Gate A — Native Kali** | Installer (`--dev`), idempotency, startup/shutdown, `/health`, `/readiness`, SQLite WAL, `0600`/`0700` permissions, diagnostics, `/dashboard` | **PASS** | [NATIVE_DEPLOYMENT_REPORT.md](../audit/kali/NATIVE_DEPLOYMENT_REPORT.md) |
| **Gate B — Functional & GUI** | Org CRUD & isolation, Target CRUD/auth/revocation/SSRF, Assessments, Findings, Replay & Regression, Forensics Ed25519 verification, Playwright GUI (all 4 viewports), PDF/HTML/JSON/CSV browser downloads | **PASS** | [BACKEND_AND_DATABASE_VERIFICATION.md](../audit/kali/BACKEND_AND_DATABASE_VERIFICATION.md), [GUI_ACCEPTANCE_REPORT.md](../audit/kali/GUI_ACCEPTANCE_REPORT.md) |
| **Gate C — Reliability & Regression** | Online backup, SHA-256 manifest, disposable restore drill, safety snapshot, failure recovery, security review, `258` pytest suite (`89%` coverage) | **PASS** | [RECOVERY_VERIFICATION.md](../audit/kali/RECOVERY_VERIFICATION.md), [SECURITY_REVIEW.md](../audit/kali/SECURITY_REVIEW.md), [REGRESSION_TEST_REPORT.md](../audit/kali/REGRESSION_TEST_REPORT.md) |
| **Gate D — Linux Docker** | Multi-stage `296MB` image, Compose PostgreSQL 16 + Redis 7 + FastAPI, `verify_docker_e2e.py`, persistence across restart, non-root/RO/cap-drop/internal-net | **PASS** | [DOCKER_VERIFICATION_REPORT.md](../audit/kali/DOCKER_VERIFICATION_REPORT.md) |
| **Gate E — CI/CD & Remote Sync** | `.github/workflows/ci.yml` created & local steps verified; remote `git push` & live GitHub Actions execution | **BLOCKED** *(unless Git auth configured)* | No GitHub credentials (`gh`, credential helper, or SSH key) configured on host |

---

## 3. Defects Remediated During Kali Acceptance

All 10 defects (`DEF-KALI-001` through `DEF-KALI-010`) are documented with root causes, fixes, and verification results in [DEFECT_REGISTER.md](../audit/kali/DEFECT_REGISTER.md). Highlights include:
- **`DEF-KALI-001` (P1):** Fixed `pyproject.toml` flat-layout discovery (`[tool.setuptools.packages.find]`), enabling `.venv/bin/llmshield` CLI installation and clean `requirements-dev.txt` installs on Python 3.14.
- **`DEF-KALI-002` (P1):** Fixed `seed_target_authorizations()` silently re-authorizing intentionally `REVOKED` targets upon server restart.
- **`DEF-KALI-008` (P1):** Fixed `SSRFSyncNetworkBackend`/`SSRFAsyncNetworkBackend` inheriting abstract `httpcore` base classes (`NotImplementedError`) and passing invalid `limits=` (`TypeError`), restoring live `OpenAICompatibleAdapter` HTTP connectivity.
- **`DEF-KALI-003`..`007`, `009`, `010` (P2–P3):** Fixed daemon readiness polling & zombie PID handling in Linux scripts, inline `onclick` apostrophe breakage, PDF cover-page ARS text overlap, CSV finding advisory summary key lookup, HTML search `oninput`, toast `textContent` escaping, `HEAD /dashboard`, undefined `logger` in `validators.py`, and SQLAlchemy `pool_pre_ping=True`.

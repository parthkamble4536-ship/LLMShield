# LLMShield — CI/CD Pipeline Documentation

**Workflow File:** [`.github/workflows/ci.yml`](../.github/workflows/ci.yml)  
**Triggers:** `push` to `main` and `pull_request` targeting `main`  

---

## 1. Pipeline Architecture

The GitHub Actions workflow runs three independent jobs under least-privilege `contents: read` permissions, with all third-party actions (`checkout`, `setup-python`, `upload-artifact`) pinned to verified immutable commit SHAs:

1. **`test` (Python Matrix: `3.11`, `3.12`, `3.13`, `3.14`):**
   - Installs `requirements.txt`, `requirements-dev.txt`, and editable package (`pip install -e . --no-deps --no-build-isolation`).
   - Executes `pytest tests/ --cov=backend/app --cov-report=term-missing --cov-report=xml --cov-fail-under=85`.
   - Uploads JUnit XML and coverage XML artifacts (`retention-days: 14`).
2. **`quality-and-security`:**
   - Verifies dependency graph consistency (`pip check`).
   - Enforces blocking critical bug and security lint checks (`ruff check --select E9,F821,S --ignore S101,S105,S106,S110 backend/app`).
   - Runs informational `mypy` type checking and enforces blocking `pip-audit -r requirements.txt --ignore-vuln CVE-2026-137940` CVE gating (exiting non-zero on any new vulnerability while documenting the single unfixed transitive `pillow` `ImageMath` TIFF advisory; uploads `pip-audit-report.json`).
   - Executes security penetration tests (`tests/security/test_penetration.py`).
   - Validates Linux shell scripts (`bash -n scripts/linux/*.sh` and `shellcheck -S error scripts/linux/*.sh`).
3. **`docker-build`:**
   - Validates `compose.yaml` (`docker compose config -q`).
   - Builds the multi-stage `Dockerfile` (`docker build -t llmshield:ci .`) and verifies `uid=10001(llmshield)` non-root execution.

---

## 2. Repository Settings & Secrets

- **Required Secrets:** None required for CI (`test`, `quality-and-security`, `docker-build` operate deterministically without external cloud credentials or API keys).
- **Recommended Branch Protection (`main`):** Require status checks `Automated Tests & Coverage`, `Static Analysis, Security & Shell Validation`, and `Docker Compose Config & Image Build` prior to merging pull requests.

---

## 3. Verification Status

- **Local Execution Equivalence:** All underlying commands (`pytest` `261 passed` with `89%` coverage `>= 85%`, `pip check`, `ruff`, `pip-audit --ignore-vuln CVE-2026-137940`, `bash -n`, `docker compose config`, `docker build`) have been executed and verified locally on Kali Linux.
- **Remote GitHub Actions Run Status:** **BLOCKED** pending local GitHub authentication and `git push origin main` to `https://github.com/parthkamble4536-ship/LLMShield.git`.

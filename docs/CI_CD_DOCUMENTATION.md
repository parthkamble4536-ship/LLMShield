# LLMShield — CI/CD Pipeline Documentation

**Workflow File:** [`.github/workflows/ci.yml`](../.github/workflows/ci.yml)  
**Triggers:** `push` to `main` and `pull_request` targeting `main`  

---

## 1. Pipeline Architecture

The GitHub Actions workflow runs three independent jobs under least-privilege `contents: read` permissions:

1. **`test` (Python Matrix: `3.11`, `3.12`, `3.13`, `3.14`):**
   - Installs `requirements.txt`, `requirements-dev.txt`, and editable package (`pip install -e . --no-deps --no-build-isolation`).
   - Executes `pytest tests/ --cov=backend/app --cov-report=term-missing --cov-report=xml --cov-fail-under=85`.
   - Uploads JUnit XML and coverage XML artifacts (`retention-days: 14`).
2. **`quality-and-security`:**
   - Verifies dependency graph consistency (`pip check`).
   - Enforces blocking critical bug and security lint checks (`ruff check --select E9,F821,S --ignore S101,S105,S106,S110 backend/app`).
   - Runs informational `mypy` type checking and `pip-audit -r requirements.txt` CVE reporting (uploading `pip-audit-report.json`).
   - Executes security penetration tests (`tests/security/test_penetration.py`).
   - Validates Linux shell scripts (`bash -n scripts/linux/*.sh` and `shellcheck -S error scripts/linux/*.sh`).
3. **`docker-build`:**
   - Validates `compose.yaml` (`docker compose config -q`).
   - Builds the multi-stage `Dockerfile` (`docker build -t llmshield:ci .`) and verifies `uid=10001(llmshield)` non-root execution.

---

## 2. Verification Status

- **Local Execution Equivalence:** All underlying commands (`pytest` with `--cov-fail-under=85`, `pip check`, `ruff`, `pip-audit`, `bash -n`, `docker compose config`, `docker build`) have been executed and verified locally on Kali Linux.
- **Remote GitHub Actions Run Status:** **BLOCKED** unless GitHub authentication (`gh auth login`, Git credential helper, or SSH deploy key) is configured on the workstation to push commits to `https://github.com/parthkamble4536-ship/LLMShield.git`.

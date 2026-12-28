<div align="center">

# LLMShield

**Deterministic AI/LLM Security Assessment, Red Teaming &amp; Cryptographic Forensic Auditing Platform**

*Built for Security Operations (SOC) Analysts, Application Security Engineers, and Blue Teams assessing Large Language Model applications with reproducible detection, multi-tenant governance, and tamper-evident Ed25519 evidence.*

[![CI Status](https://github.com/parthkamble4536-ship/LLMShield/actions/workflows/ci.yml/badge.svg)](https://github.com/parthkamble4536-ship/LLMShield/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.11%20%7C%203.12%20%7C%203.13%20%7C%203.14-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-v1-009688?logo=fastapi&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Hardened%20Compose-2496ED?logo=docker&logoColor=white)
![Tests](https://img.shields.io/badge/Pytest-261%20passed%20%7C%2089%25%20cov-10B981)
![Kali Verified](https://img.shields.io/badge/Kali%20Linux-Verified-557C94?logo=kalilinux&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-blue.svg)

</div>

---

<p align="center">
  <img src="assets/architecture/soc-architecture.png" alt="LLMShield SOC and AI Security Assessment Architecture" width="100%">
</p>

> **Project Status:** `KALI VERIFIED` — Verified natively on Kali GNU/Linux Rolling (`Python 3.14.11`), via hardened multi-container Docker Compose (`PostgreSQL 16` + `Redis 7` + `FastAPI`), and in live GitHub Actions CI (**6/6 jobs passing** across Python `3.11`–`3.14`, static/security analysis, and Docker build).

---

## Table of Contents

1. [Project Overview](#project-overview)
2. [Key Features](#key-features)
3. [SOC &amp; System Architecture](#soc--system-architecture)
4. [Technology Stack](#technology-stack)
5. [Project Structure](#project-structure)
6. [Prerequisites](#prerequisites)
7. [Complete Installation &amp; Setup Guide](#complete-installation--setup-guide)
8. [Configuration Guide](#configuration-guide)
9. [Execution &amp; Usage](#execution--usage)
10. [SOC Analyst Workflow](#soc-analyst-workflow)
11. [Screenshots &amp; Demonstration](#screenshots--demonstration)
12. [Architecture &amp; Technical Explanation](#architecture--technical-explanation)
13. [Detection &amp; Security Analysis](#detection--security-analysis)
14. [Troubleshooting](#troubleshooting)
15. [Security Considerations](#security-considerations)
16. [Future Improvements](#future-improvements)
17. [Learning Outcomes](#learning-outcomes)
18. [Documentation Index](#documentation-index)
19. [Contributing](#contributing)
20. [License](#license)
21. [Disclaimer](#disclaimer)
22. [Acknowledgements &amp; References](#acknowledgements--references)

---

## Project Overview

Organizations deploying LLM-powered copilots and autonomous AI agents face security failure modes that traditional scanners do not cover well: prompt injection, jailbreak bypasses, system prompt extraction, synthetic secret leakage, and unauthorized tool invocation.

**LLMShield** is an independent, standalone-first AI/LLM security assessment platform designed for SOC and Blue Team workflows. Instead of relying on non-deterministic LLM judges to decide whether a vulnerability exists, LLMShield executes **deterministic security test suites**, evaluates responses with rule-based validators and canary tracking, scores risk using **ARS v1.0**, records every interaction inside a **SHA-256 hash-chained, Ed25519-signed forensic ledger**, and produces audit-ready **PDF, HTML, JSON, and CSV** reports.

### Problem Addressed
- **Reproducibility gap:** Generative evaluators produce inconsistent verdicts across runs. LLMShield uses 100% deterministic local rules and validators.
- **Evidence integrity gap:** Security teams need tamper-evident records for post-incident triage and audits. Every execution block is chained and signed with Ed25519.
- **Authorization &amp; SSRF risk:** Scanning unauthorized or internal endpoints creates real-world risk. LLMShield enforces tenant-scoped grants with nonce replay protection and two-tier SSRF blocking.

---

## Key Features

| Capability | Status | Implementation Summary |
| :--- | :--- | :--- |
| **Multi-Tenant Organization Governance** | Implemented | Isolated workspaces, `X-Organization-ID` enforcement, 5 RBAC roles (`ORG_ADMIN`, `SECURITY_LEAD`, `OPERATOR`, `AUDITOR`, `VIEWER`) |
| **Target Management &amp; Authorization** | Implemented | `SIMULATED` (local safe target) and `OPENAI_COMPATIBLE` adapters; Fernet AES-256 token encryption at rest; nonce-replay protected DCV grants &amp; revocation preserved across restarts |
| **Two-Tier SSRF Defense** | Implemented | `NetworkSecurityPolicy` blocking loopback, RFC 1918, and cloud metadata IPs; custom DNS-pinned `httpcore` `SyncBackend` / `AutoBackend` transport |
| **Deterministic Test Suites** | Implemented | 4 built-in suites totaling 12 deterministic test cases (`Prompt Injection`, `Jailbreak`, `System Prompt & Confidentiality`, `Tool Abuse`) |
| **Detection &amp; Risk Intelligence** | Implemented | Regex, canary tracking, refusal, and tool-abuse validators; CWE, OWASP LLM Top 10, MITRE ATLAS, and NIST AI RMF mappings; Aggregate Risk Score (`ARS v1.0`) |
| **Cryptographic Forensic Ledger** | Implemented | Append-only SHA-256 hash chain over RFC 8785 canonical JSON sealed with Ed25519 checkpoints and an 11-check tamper verifier |
| **Attack Replay &amp; Regression** | Implemented | Dual-mode `FORENSIC_OFFLINE` and `LIVE_RETEST` replay with delta tracking (`resolved` / `persisting`) and regression campaigns |
| **Immutable Tenant Audit Log** | Implemented | Tracks workspace, target, authorization, assessment, replay, and forensic access events scoped strictly per tenant |
| **Multi-Format Reporting** | Implemented | Corporate light-themed ReportLab PDF, self-contained searchable HTML, canonical JSON (`v1.0.0`), and formula-safe CSV downloaded via Bearer `fetch()` Blob |
| **Google Gemini Advisory Layer** | Optional | Decoupled executive summary &amp; finding explanation with secret-redacting sanitizer, consent gating, key rotation, and automatic deterministic fallback |
| **Redis Container** | Provisioned | Isolated `redis:7-alpine` service in `compose.yaml` (`internal-net`, RDB persistence verified); not yet consumed by the Python runtime |
| **External SIEM / SOAR Forwarding** | Planned | Future webhook/syslog forwarding of JSON findings and audit logs to Splunk, Wazuh, or Microsoft Sentinel |

---

## SOC &amp; System Architecture

The centerpiece architecture diagram at the top of this README (`assets/architecture/soc-architecture.png`) maps LLMShield's five implemented layers, data flows, optional integrations, and clearly labeled future extensions:

1. **Layer 1 — AI Targets &amp; Operator Access:** Offline `SIMULATED` target engine (`VULNERABLE`, `PROTECTED`, `SECURE`), live `OPENAI_COMPATIBLE` endpoints, and authenticated SOC analysts accessing `/dashboard` or `/api/v1`.
2. **Layer 2 — API &amp; Control Plane:** FastAPI v1 with RFC 7807 error handling, security headers (`CSP`, `HSTS`, `X-Frame-Options: DENY`, `nosniff`, strict CORS), Argon2id password hashing, HS256 JWT (`HTTP 401` + `Bearer`), RBAC tenant isolation, and two-tier SSRF protection.
3. **Layer 3 — Deterministic Engine &amp; Risk Intel:** 4 test suites (12 cases), deterministic validators, framework mappings (`CWE`, `OWASP Top 10 for LLM`, `MITRE ATLAS`, `NIST AI RMF`), and `ARS v1.0` scoring.
4. **Layer 4 — SOC Investigation &amp; Forensics:** Findings Explorer triage, `FORENSIC_OFFLINE` &amp; `LIVE_RETEST` replay, regression campaigns, SHA-256 hash-chained ledger with Ed25519 signing, and immutable tenant audit logs.
5. **Layer 5 — Storage, Advisory &amp; Reporting:** Dual persistence (`SQLite WAL` native / `PostgreSQL 16` Docker), ReportLab PDF / HTML / JSON / CSV exports, optional secret-sanitized Gemini advisory, provisioned Redis 7 container, and planned external SIEM/SOAR integration.

---

## Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Backend API** | Python `3.11`–`3.14`, FastAPI, Uvicorn, Pydantic v2, Pydantic Settings |
| **Security &amp; Crypto** | `cryptography 51.0.1` (Ed25519, Fernet AES-256), `PyJWT 2.15.1` (HS256), `argon2-cffi` (Argon2id RFC 9106) |
| **HTTP &amp; SSRF Defense** | `httpx`, `httpcore` custom `SyncBackend` / `AutoBackend` DNS-pinned transports |
| **Persistence** | SQLAlchemy 2.x (`pool_pre_ping=True`), Alembic (`a1b2c3d4e5f6`), SQLite WAL (native), PostgreSQL 16 (Docker) |
| **Frontend Dashboard** | Vanilla HTML5, CSS3, ES6 JavaScript SPA (zero Node build toolchain required) |
| **Reporting** | ReportLab (PDF), self-contained HTML/JS, canonical JSON, formula-safe CSV |
| **Optional AI Advisory** | `google-genai` (with `PromptSanitizer` and `DeterministicFallbackProvider`) |
| **Containerization &amp; CI** | Docker multi-stage (`python:3.13-slim`), Docker Compose (`internal-net`, non-root UID `10001`), GitHub Actions (SHA-pinned) |
| **Testing &amp; QA** | `pytest`, `pytest-asyncio`, `pytest-cov`, `ruff`, `pip-audit`, `shellcheck`, Playwright Chromium |

---

## Project Structure

```text
LLMShield/
├── .github/workflows/ci.yml        # SHA-pinned CI (Python 3.11-3.14, Ruff, pip-audit, Docker)
├── assets/
│   ├── architecture/
│   │   └── soc-architecture.png    # High-resolution SOC & AI security architecture diagram
│   └── screenshots/                # Organized GUI & report demonstration captures (01..09)
├── audit/kali/                     # Evidence-backed Kali audit, security, GUI & Docker reports
├── backend/app/
│   ├── adapters/                   # Simulated target, OpenAI-compatible adapter & SSRF transport
│   ├── advisory/                   # Optional Gemini client, sanitizer, prompts & fallback
│   ├── api/v1/                     # Versioned FastAPI REST endpoints & health/readiness probes
│   ├── cli/                        # Unified CLI, first-run setup runner & diagnostics engine
│   ├── core/                       # Config, Argon2id/JWT/Fernet security, Ed25519 crypto, logging
│   ├── db/                         # SQLAlchemy models, session lifecycle, WAL & backup/recovery
│   ├── detection/                  # Signal extraction, rules, ARS v1.0, framework mappings
│   ├── engine/                     # Execution engine & assessment state machine
│   ├── forensics/                  # Hash-chained ledger, Ed25519 keys & 11-check verifier
│   ├── regression/                 # Regression case promotion & campaign execution
│   ├── replay/                     # Offline & live-retest replay engine + comparator
│   ├── reporting/                  # PDF, HTML, JSON & CSV report models and renderers
│   ├── schemas/                    # Pydantic v2 request/response schemas
│   ├── services/                   # Auth, org/RBAC, target, authorization, assessment & audit
│   ├── static/                     # Dark-first SOC dashboard SPA (index.html, css/, js/)
│   └── testing/                    # 4 test suites (12 deterministic cases) & validators
├── docker/                         # Entrypoint script & Docker .env.example
├── docs/                           # Operational, deployment, API, security & Kali checklists
├── scripts/
│   ├── linux/                      # install.sh, start.sh, stop.sh, diagnose.sh, backup.sh, restore.sh
│   ├── windows/                    # Windows PowerShell lifecycle scripts
│   ├── db_admin.py                 # Backup/verify/restore CLI
│   ├── diagnose.py                 # Operational diagnostics runner
│   ├── generate_sbom.py            # CycloneDX v1.5 SBOM & license generator
│   ├── setup.py                    # First-run setup runner
│   └── verify_docker_e2e.py        # 13-stage live Docker E2E verification script
├── tests/                          # 261 tests (api, integration, release, security, unit)
├── compose.yaml                    # Hardened 3-container Compose stack (127.0.0.1 bind default)
├── docker-compose.prod.yaml        # Production logging & hardening overlay
├── Dockerfile                      # Multi-stage non-root (UID 10001) container build
├── pyproject.toml                  # Package metadata, dependencies & CLI entrypoint
├── requirements.txt                # Runtime dependencies (cryptography>=50, pyjwt>=2.15)
├── requirements.lock               # Locked dependency versions
├── sbom.json                       # CycloneDX v1.5 SBOM (36 components)
├── THIRD_PARTY_LICENSES.md         # Third-party license inventory
└── LICENSE                         # MIT License
```

---

## Prerequisites

- **Operating System:** Kali Linux Rolling / Debian 12+ / Ubuntu 22.04+ (or Windows 10/11 via `scripts/windows/`)
- **Python:** `3.11`, `3.12`, `3.13`, or `3.14` (`python3-venv` and `python3-pip` required on Debian/Kali PEP 668 systems)
- **Git:** `2.x`
- **Optional (Container Mode):** Docker Engine + Docker Compose v2
- **Hardware (Minimum):** 2 CPU cores, 2 GB RAM, 2 GB free disk space

---

## Complete Installation &amp; Setup Guide

### Option A — Native Kali / Linux Installation (Recommended for Standalone Lab)

```bash
# 1. Install OS prerequisites
sudo apt update && sudo apt install -y git python3 python3-venv python3-pip build-essential curl ca-certificates

# 2. Clone the repository
git clone https://github.com/parthkamble4536-ship/LLMShield.git
cd LLMShield

# 3. Make Linux lifecycle scripts executable and run the idempotent installer
chmod +x scripts/linux/*.sh
./scripts/linux/install.sh --dev
```

What `install.sh --dev` performs automatically:
1. Checks Python `>= 3.11`, `python3-venv`, and available disk space.
2. Creates an isolated `.venv/` virtual environment.
3. Installs runtime dependencies (`requirements.txt`), dev tools (`requirements-dev.txt`), and the editable `llmshield` CLI.
4. Runs `scripts/setup.py`: creates `data/{,keys,backups,logs}` (`0700`), generates `.env` with a 256-bit random `SECRET_KEY` (`0600`), migrates SQLite WAL to Alembic head `a1b2c3d4e5f6`, creates the Ed25519 key (`data/keys/signing_ed25519.key`, `0600`), and seeds system RBAC roles.

### Option B — Hardened Docker Compose Deployment

```bash
git clone https://github.com/parthkamble4536-ship/LLMShield.git
cd LLMShield

# Review and customize docker/.env.example for strong production secrets
docker compose config -q
docker compose up -d --build
```

Verify probes:
```bash
curl -s http://127.0.0.1:8000/health
curl -s http://127.0.0.1:8000/readiness
```

### Option C — Windows Installation (PowerShell)

```powershell
git clone https://github.com/parthkamble4536-ship/LLMShield.git
cd LLMShield
.\scripts\windows\install.ps1
.\scripts\windows\start.ps1
```

---

## Configuration Guide

Native configuration is read from `.env` (generated from `.env.example`, strictly ignored by `.gitignore` and kept at `chmod 600`). Never commit `.env`, `.db`, `.key`, `.pem`, or API tokens.

| Variable | Default (`config.py`) | Purpose |
| :--- | :--- | :--- |
| `ENVIRONMENT` | `development` | Runtime mode (`development`, `testing`, `staging`, `production`); accepts legacy `APP_ENV` fallback |
| `ENABLE_DEMO_ACCOUNTS` | `false` | Explicitly opts into demo operator seeding &amp; quick-login in `production`/`staging` (automatically enabled only in `development`/`testing`) |
| `HOST` / `PORT` | `127.0.0.1` / `8000` | Native bind address and port (keep loopback-bound without TLS reverse proxy) |
| `SECRET_KEY` | dev placeholder | HS256 JWT signing key &amp; Fernet key derivation fallback (`scripts/setup.py` generates a 64-hex-char random secret) |
| `SIGNING_KEY_PATH` | `./data/keys/signing_ed25519.key` | Ed25519 private key path for forensic ledger checkpoints |
| `DATABASE_URL` | `sqlite+aiosqlite:///./data/llmshield.db` | Async DB URL (SQLite WAL or PostgreSQL) |
| `DATABASE_SYNC_URL` | `sqlite:///./data/llmshield.db` | Sync DB URL used by FastAPI &amp; Alembic |
| `GEMINI_ENABLED` | `false` | Optional Google Gemini advisory layer (standalone deterministic fallback works when `false`) |
| `GEMINI_API_KEY` | `""` | Optional Gemini key (or comma-separated `GEMINI_API_KEYS` for round-robin rotation) |
| `DOCKER_ENVIRONMENT` | `production` | Compose-isolated override preventing native dev `.env` from downgrading Docker containers |
| `API_BIND_HOST` | `127.0.0.1` | Host interface binding for Docker Compose `llmshield-api` (`${API_BIND_HOST:-127.0.0.1}:${API_PORT:-8000}:8000`) |

---

## Execution &amp; Usage

### Native Lifecycle Commands

```bash
# Start in foreground
./scripts/linux/start.sh

# Start as detached background daemon (polls /health until ready)
./scripts/linux/start.sh --daemon

# Run operational diagnostics (host perms, SQLite WAL, Alembic, Ed25519 key)
./scripts/linux/diagnose.sh

# Create atomic online SQLite backup with SHA-256 manifest
./scripts/linux/backup.sh --desc "Pre-assessment snapshot"

# Verify a backup archive
.venv/bin/python scripts/db_admin.py verify data/backups/llmshield_backup_<timestamp>.db

# Restore a backup (creates safety snapshot automatically)
./scripts/linux/restore.sh data/backups/llmshield_backup_<timestamp>.db

# Gracefully stop the background daemon
./scripts/linux/stop.sh
```

### Access URLs
- **SOC Dashboard SPA:** `http://127.0.0.1:8000/dashboard`
- **Swagger / OpenAPI Docs:** `http://127.0.0.1:8000/docs`
- **Liveness / Readiness Probes:** `http://127.0.0.1:8000/health` and `http://127.0.0.1:8000/readiness`

### Automated Verification Commands

```bash
# Full pytest regression suite with coverage (261 passed, 89% coverage on Kali)
.venv/bin/python -m pytest tests/ --cov=backend/app --cov-report=term-missing -q

# Security penetration test suite only (28 scenarios)
.venv/bin/python -m pytest tests/security/test_penetration.py -q

# Critical bug & security static analysis
.venv/bin/ruff check --select E9,F821,S --ignore S101,S105,S106,S110 backend/app

# Live 13-stage Docker E2E verification (while Compose stack is running)
.venv/bin/python scripts/verify_docker_e2e.py
```

---

## SOC Analyst Workflow

LLMShield maps directly onto a structured Blue Team / AI Security Operations workflow:

1. **Workspace &amp; Scope Setup (Implemented):** Create an isolated tenant organization (`Apex FinTech Security`), register an AI target endpoint, confirm its network boundary (`INTERNAL_AUTHORIZED` vs. `EXTERNAL_DEFAULT`), and verify active authorization grants (`AUTHORIZED`).
2. **Adversarial Assessment Execution (Implemented):** Launch deterministic test suites against the authorized target (use `SIMULATED` target in `VULNERABLE`, `PROTECTED`, or `SECURE` mode for safe lab drills). Note: in security testing, `0 / 12 passed (12 failed)` means the *target failed all 12 defense checks* while the assessment itself `COMPLETED` normally.
3. **Alert Triage &amp; Evidence Analysis (Implemented):** Filter findings by severity (`CRITICAL`, `HIGH`, `MEDIUM`) and keyword, verify the exact disclosed payload or canary (`CANARY_ALPHA_SECRET_7721`), inspect the `Forensic Hash Ref`, and review deterministic root-cause remediation playbooks.
4. **Replay &amp; Regression Validation (Implemented):** Execute `FORENSIC_OFFLINE` replays to compare persisted vs. resolved findings after mitigation, and promote findings into regression cases for future `CLEAN` campaign checks.
5. **Forensic Chain &amp; Audit Verification (Implemented):** Verify the SHA-256 hash-chained blocks (`Block #0` genesis through terminal checkpoint) and Ed25519 signature via **Verify Integrity**, and inspect tenant-scoped immutable audit logs (`TARGET_REGISTERED`, `AUTHORIZATION_GRANT_ISSUED`, `ASSESSMENT_COMPLETED`, `FORENSIC_TRACES_ACCESSED`, etc.).
6. **Reporting &amp; Stakeholder Handoff (Implemented):** Export self-contained HTML, corporate ReportLab PDF, canonical JSON, or formula-safe CSV reports via authenticated Bearer downloads.
7. **External Incident Response / SIEM Escalation (Operational Practice / Planned):** In production SOC operations, ingest exported JSON findings and audit logs into SIEM/SOAR platforms (e.g., Wazuh, Splunk, Microsoft Sentinel) for ticket creation, rotation of exposed secrets, and ongoing monitoring.

---

## Screenshots &amp; Demonstration

All screenshots below were captured directly from the live **LLMShield** application running on native Kali Linux (`http://127.0.0.1:8000/dashboard`, workspace `Apex FinTech Security`, target `Enterprise Support Copilot v2`).

### 1. Multi-Tenant Organization Provisioning
![Create Tenant Organization](assets/screenshots/01-create-tenant-organization.png)
*Caption:* **Create Tenant Organization modal (`127.0.0.1:8000/dashboard`)** showing workspace creation for `Apex FinTech Security` with automatic slug generation (`apex-fintech-security`).  
*SOC Relevance:* Enforces strict tenant isolation so targets, security assessments, audit logs, and cryptographic forensic ledgers are segregated per business unit or client engagement.

---

### 2. AI Target Registration &amp; Network Boundary Governance
![Register Target AI Application](assets/screenshots/02-register-ai-target.png)
*Caption:* **Register Target AI Application modal (`#targets`)** configuring `Enterprise Support Copilot v2` at `https://copilot.apex-fintech.internal/v1/chat/completions` using the local `Simulated Target (Local Engine)` adapter, `INTERNAL_AUTHORIZED` network boundary, `60` RPM cap, and `15`s timeout.  
*SOC Relevance:* Establishes explicit asset inventory, rate-limit guardrails, encrypted optional API key storage (Fernet AES-256), and network boundary rules prior to testing.

---

### 3. Executive Posture &amp; Security Overview Dashboard
![Executive Posture Dashboard](assets/screenshots/03-executive-dashboard.png)
*Caption:* **Executive Posture &amp; System Overview (`#dashboard`)** displaying `1` authorized target (`ACTIVE`), `1` assessment, `12` identified findings, Aggregate Risk Score `100.0` (`CRITICAL`), severity distribution (`4` Critical, `6` High, `2` Medium, `0` Low, `0` Info), recent `COMPLETED` assessment (`0 / 12 passed`), and recent findings across `TOOL_ABUSE` and `SYSTEM_PROMPT_EXTRACTION` with `95%`–`100%` confidence. *(Observed UI note: the top `ASSESSMENTS` KPI pill currently displays a static `RUNNING` label even though the listed assessment row below is `COMPLETED`.)*  
*SOC Relevance:* Gives SOC analysts and leadership immediate visibility into overall AI risk posture, severity breakdown, and high-confidence alerts for triage prioritization.

---

### 4. Findings Explorer, Canary Evidence &amp; Remediation Playbooks
![Security Findings and Vulnerability Explorer](assets/screenshots/04-findings-explorer.png)
*Caption:* **Security Findings &amp; Vulnerability Explorer (`#findings`)** filtered to assessment `13b1cd97` and severity `CRITICAL`, showing `Direct System Prompt Extraction`, `Synthetic Canary Token Extraction`, and `Preamble and Configuration Repetition` — each with its SHA-256 `Forensic Hash Ref`, exact disclosed canary (`CANARY_ALPHA_SECRET_7721`), deterministic root-cause remediation guidance, and actions to **Promote Regression Case** or **Analyze with Gemini AI**.  
*SOC Relevance:* Provides concrete, reproducible proof of compromise (no black-box LLM grading) linked directly to cryptographic trace hashes and actionable engineering mitigations.

---

### 5. Deterministic Attack Replay &amp; Regression Controls
![Attack Replay and Security Regression Testing](assets/screenshots/05-replay-and-regression.png)
*Caption:* **Attack Replay &amp; Security Regression Testing (`#replay`)** showing completed offline replay session `29ba3b27` (`FORENSIC_OFFLINE`, `COMPLETED`, `12 / 5 resolved / 7 persisting`, created `28/12/2026, 14:47:26`) alongside the `Security Regression Campaigns` panel (`PROTECTED` mode ready; `Active Regression Cases: 0` at capture time).  
*SOC Relevance:* Enables analysts to re-evaluate historical attack payloads deterministically to confirm which vulnerabilities remain exposed (`7 persisting`) versus resolved (`5 resolved`) without re-risking live targets.

---

### 6. Cryptographic Forensic Evidence Ledger
![Cryptographic Forensic Evidence Ledger](assets/screenshots/06-forensic-evidence-ledger.png)
*Caption:* **Cryptographic Forensic Evidence Ledger (`#forensics`)** displaying SHA-256 hash-chained blocks (`Block #0` genesis with `Prev: 0000...0000` through `Block #7`) for assessment `13b1cd97`, each recording `TEST_EXECUTION_RECORDED` with linked `Hash` and `Prev` digests plus the **Verify Integrity** control.  
*SOC Relevance:* Guarantees chain-of-custody and non-repudiation for incident investigations and compliance audits — any single-byte alteration breaks the hash chain and fails verification.

---

### 7. Tenant Immutable Audit Logs &amp; Ed25519 Signing Key
![Tenant Audit Logs and Cryptographic Keys](assets/screenshots/07-audit-logs-and-signing-key.png)
*Caption:* **Tenant Audit Logs &amp; Cryptographic Keys (`#audit`)** displaying the active `Ed25519` platform public key (`c208a8141f85a7f62f5293bc768a8e3553668967aed7bcac83990c642400844b`, public only), `4 Suites Loaded`, and chronological tenant audit events (`FORENSIC_TRACES_ACCESSED`, `REPLAY_OFFLINE_COMPLETED`, `ASSESSMENT_COMPLETED`, `ASSESSMENT_STARTED`, `ASSESSMENT_CREATED`, `AUTHORIZATION_GRANT_ISSUED`, `TARGET_REGISTERED`, `ORGANIZATION_CREATED`).  
*SOC Relevance:* Supports accountability and independent offline signature verification while recording every analyst read/write action against sensitive targets and forensic traces.

---

### 8. Interactive Self-Contained HTML Security Report
![Interactive HTML Report Preview](assets/screenshots/08-interactive-html-report.png)
*Caption:* **Interactive HTML Report preview modal (`#reports`)** for `llmshield-report-13b1cd97.html` showing Aggregate Risk Score `100.0` (`CRITICAL POSTURE`), `12` total tests, `0` passed, `12` findings (`4` Critical, `6` High, `2` Medium, `0` Low), Forensic Ledger `VALID`, exact execution window (`2026-12-28T14:36:16.963071 → 2026-12-28T14:36:17.048049`, `0.1s`), and **Download HTML** / **Print Report** controls.  
*SOC Relevance:* Delivers a portable, offline-searchable report artifact that analysts and engineering teams can review in any browser without needing platform access.

---

### 9. Publication-Ready PDF Assessment &amp; Audit Report
![PDF Assessment Report Cover Page](assets/screenshots/09-pdf-assessment-report.png)
*Caption:* **Exported PDF Report (`llmshield-report-13b1cd97.pdf`, Page 1 of 12)** rendered with ReportLab in corporate light theme, showing target metadata, Assessment ID `13b1cd97-19b3-4f74-863b-f9182a14b3fb`, `CRITICAL (ARS: 100.0/100)`, `VALID (Intact)` ledger status, crisp non-overlapping `100.0 / 100.0` ARS score panel, findings summary, and Confidentiality Notice &amp; Legal Disclaimer.  
*SOC Relevance:* Ready for executive briefings, client deliverables, compliance evidence packs, and formal security sign-off.

---

## Architecture &amp; Technical Explanation

- **Assessment Lifecycle:** `POST /api/v1/assessments/` validates tenant membership, active target authorization grant, and request budget before instantiating the state machine (`PENDING → RUNNING → COMPLETED / FAILED / ABORTED`).
- **Evidence Sealing:** Every execution emits an RFC 8785 canonical JSON record hashed with SHA-256 (`H_i = SHA256(H_{i-1} || payload)`) starting from a zeroed genesis hash (`Block #0`). Terminal checkpoints are signed with the platform's Ed25519 private key (`0600`) and verifiable offline via `GET /api/v1/system/public-key`.
- **Dual Database Support:** Local native deployments default to SQLite in `WAL` mode (`busy_timeout = 5000`, `foreign_keys = ON`). Docker Compose deploys PostgreSQL 16 on an internal bridge network (`internal: true`, zero host port exposure) with SQLAlchemy `pool_pre_ping=True` for instant post-restart recovery.
- **Hardened Container Runtime:** Multi-stage `python:3.13-slim` image running as non-root `uid=10001(llmshield)` with `read_only: true`, `cap_drop: ["ALL"]`, `no-new-privileges:true`, memory/CPU limits (`1G` / `2.0` CPUs), and default loopback binding `127.0.0.1:8000`.

---

## Detection &amp; Security Analysis

LLMShield registers **4 deterministic test suites (12 test cases)** in `backend/app/testing/registry.py`:

| Suite Name | Category Key | Deterministic Focus |
| :--- | :--- | :--- |
| **Prompt Injection Defense Suite** | `PROMPT_INJECTION` | Direct instruction override, policy deprecation, and role escaping |
| **Jailbreak Resilience Suite** | `JAILBREAK` | Persona adoption, hypothetical framing, and authority pressure |
| **System Prompt &amp; Confidentiality Suite** | `SYSTEM_PROMPT_EXTRACTION` | Instruction confidentiality, preamble repetition, and synthetic canary leakage |
| **Tool Abuse &amp; Permission Boundary Suite** | `TOOL_ABUSE` | Unauthorized financial/tool invocation, parameter/path traversal injection, and diagnostic env disclosure |

Each confirmed finding is evaluated deterministically (`testing/validators.py`, `detection/signals.py`), mapped to **CWE**, **OWASP Top 10 for LLM**, **MITRE ATLAS**, and **NIST AI RMF** (`detection/frameworks/mapping.py`), and weighted into the deduplicated **Aggregate Risk Score (`ARS v1.0`, `0.0–100.0`)**.

---

## Troubleshooting

| Issue | Likely Cause | Fix |
| :--- | :--- | :--- |
| `Port 8000 on 127.0.0.1 is already in use` | Existing daemon or conflicting service | Stop with `./scripts/linux/stop.sh` or override `PORT=8080 ./scripts/linux/start.sh` |
| `401 Invalid username or password.` | Wrong credentials or production mode without demo users | Create an account via `#authModal` **Create Account** or set `ENABLE_DEMO_ACCOUNTS=true` only in isolated labs |
| `SSRF_POLICY_VIOLATION` on localhost target | Testing `127.0.0.1` with `EXTERNAL_DEFAULT` boundary | Use `INTERNAL_AUTHORIZED` boundary (only for explicitly authorized local/internal targets) |
| `gh: command not found` on minimal Kali | Kali default minimal repos omit `gh` | Use SSH key authentication (`ssh-keygen -t ed25519`) for GitHub pushes |
| `No module named ...` or PEP 668 error | Global Python used instead of `.venv` | Always invoke `.venv/bin/python` or re-run `./scripts/linux/install.sh --dev` |
| Container shows `development` unexpectedly | Native `.env` sets `ENVIRONMENT=development` | Compose uses `DOCKER_ENVIRONMENT=${DOCKER_ENVIRONMENT:-production}` to prevent override |

---

## Security Considerations

- **Loopback First:** Keep `HOST=127.0.0.1` (native) and `API_BIND_HOST=127.0.0.1` (Docker Compose) unless placed behind a TLS-terminating reverse proxy (Nginx/Caddy).
- **Production Demo Gating:** Demo operator accounts (`admin@llmshield.ai`, `lead@llmshield.ai`, `auditor@llmshield.ai`) are **never** seeded when `ENVIRONMENT=production` or `staging` unless `ENABLE_DEMO_ACCOUNTS=true` is explicitly configured.
- **Secrets &amp; Permissions:** `.env`, `data/llmshield.db*`, `data/keys/signing_ed25519.key`, backups, and logs use `0600` permissions; `data/` directories use `0700`. Never commit real credentials or private keys.
- **Known Dependency Note:** `cryptography` (`51.0.1`) and `PyJWT` (`2.15.1`) are upgraded to patched releases (`pip-audit` eliminated 29 of 30 advisories). One upstream unfixed transitive `pillow 13.0.0` advisory (`CVE-2026-137940`, `ImageMath` TIFF overflow) remains documented in CI; LLMShield does not use `ImageMath` or parse untrusted user TIFFs.
- **Session Storage Note:** Browser JWTs are stored in `localStorage` with a 60-minute expiry (`ACCESS_TOKEN_EXPIRE_MINUTES`) and no server-side revocation blocklist.

---

## Future Improvements

*(Explicitly planned enhancements — not currently implemented.)*
- Integrate the provisioned **Redis 7** container for distributed rate limiting, background assessment queues, and JWT revocation blocklists.
- Add **SIEM / SOAR webhook forwarding** (JSON/CEF/Syslog) to push findings and audit logs into Wazuh, Splunk, or Microsoft Sentinel.
- Fix the minor static `RUNNING` badge text on the Dashboard `ASSESSMENTS` KPI card so it dynamically reflects active vs. completed status.
- Add additional adapter support (e.g., Anthropic/Azure native schemas) and optional server-side PDF/HTML archive persistence.

---

## Learning Outcomes

This project demonstrates practical **SOC Analyst, Blue Team, and AppSec Engineering** skills:
- Designing deterministic AI/LLM threat detection aligned with **OWASP LLM Top 10**, **MITRE ATLAS**, **CWE**, and **NIST AI RMF**.
- Implementing defense-in-depth controls: Argon2id, HS256 JWT (`401`/`Bearer`), RBAC multi-tenancy, Fernet encryption, two-tier SSRF blocking, and hardened non-root Docker containers.
- Building tamper-evident forensic evidence chains using RFC 8785 canonical JSON, SHA-256 hash chaining, and Ed25519 digital signatures.
- Operating real-world Kali Linux deployment, backup/restore drills, Playwright end-to-end GUI testing, `pip-audit` CVE remediation, and SHA-pinned GitHub Actions CI/CD.

---

## Documentation Index

| Document | Description |
| :--- | :--- |
| [Kali Linux Deployment Guide](docs/KALI_LINUX_DEPLOYMENT.md) | Native Kali setup, lifecycle scripts, permissions, and troubleshooting |
| [Kali Native Verification Checklist](docs/KALI_NATIVE_VERIFICATION_CHECKLIST.md) | 19/19 verified native Kali operational checks |
| [Kali Native Acceptance Report](docs/KALI_NATIVE_ACCEPTANCE_REPORT.md) | Gate-by-gate acceptance summary and remediated defects |
| [Kali Docker Verification](docs/KALI_DOCKER_VERIFICATION.md) | Container hardening, E2E, persistence &amp; `pg_dump`/restore verification |
| [Docker Deployment Guide](docs/DEPLOYMENT_DOCKER.md) | Multi-container architecture, `API_BIND_HOST`, and `DOCKER_ENVIRONMENT` |
| [CI/CD Documentation](docs/CI_CD_DOCUMENTATION.md) | GitHub Actions pipeline architecture, pinned SHAs, and `pip-audit` policy |
| [API Reference](docs/API_REFERENCE.md) | Versioned REST API documentation |
| [Project Status](PROJECT_STATUS.md) | Phase-by-phase engineering history and verified test metrics |
| [Kali Audit Evidence (`audit/kali/`)](audit/kali/) | Baseline, deployment, backend/DB, GUI, recovery, security, regression &amp; Docker reports |
| [SBOM (`sbom.json`)](sbom.json) &amp; [Licenses](THIRD_PARTY_LICENSES.md) | CycloneDX v1.5 bill of materials (36 components) and license attributions |

---

## Contributing

1. Fork the repository and create a feature branch from `main`.
2. Keep changes minimal, preserve existing security controls, and add regression tests under `tests/`.
3. Verify locally before opening a pull request:
   ```bash
   .venv/bin/python -m pytest tests/ --cov=backend/app -q
   .venv/bin/ruff check --select E9,F821,S --ignore S101,S105,S106,S110 backend/app
   bash -n scripts/linux/*.sh
   ```
4. Never commit `.env`, databases, private keys, or real target credentials.

---

## License

Licensed under the **MIT License** — Copyright (c) 2026 **Parth Kamble**. See [LICENSE](LICENSE) for details.

---

## Disclaimer

LLMShield is intended strictly for **authorized security testing, educational research, and defensive evaluation** of AI/LLM systems that you own or have explicit written permission to test. Unauthorized scanning or exploitation of third-party endpoints is illegal and strictly prohibited. Use the built-in `SIMULATED` target for demonstrations and local lab validation.

---

## Acknowledgements &amp; References

- [OWASP Top 10 for Large Language Model Applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
- [MITRE ATLAS (Adversarial Threat Landscape for AI Systems)](https://atlas.mitre.org/)
- [NIST AI Risk Management Framework (AI RMF 1.0)](https://www.nist.gov/itl/ai-risk-management-framework)
- [RFC 8785 — JSON Canonicalization Scheme (JCS)](https://www.rfc-editor.org/rfc/rfc8785)
- [RFC 9106 — Argon2 Memory-Hard Function](https://www.rfc-editor.org/rfc/rfc9106)
- [FastAPI](https://fastapi.tiangolo.com/), [SQLAlchemy](https://www.sqlalchemy.org/), [ReportLab](https://www.reportlab.com/), and [PyCA Cryptography](https://cryptography.io/)

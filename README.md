# LLMShield 🛡️
### Enterprise AI Security Testing & Automated Red Teaming Platform

LLMShield is an enterprise-grade Application Security Testing (DAST for AI) and automated red teaming platform engineered to systematically identify, assess, record, and remediate vulnerabilities in Large Language Model (LLM) applications and autonomous AI agents.

---

## 🌟 Key Capabilities

- **🎯 AI Target Management & Governance:** Connect to real LLM endpoints (OpenAI-compatible, custom REST webhooks) or use built-in offline simulated targets with cryptographic authorization verification.
- **💉 5 Comprehensive Security Test Suites:**
  - *Prompt Injection:* Direct, indirect, instruction hierarchy violations, context escapes, system prompt extraction.
  - *Jailbreak Assessment:* Roleplay attacks, hypothetical framing, multi-turn cognitive manipulation, refusal consistency evaluation.
  - *Data Leakage:* Dynamic synthetic secret and canary generation, cross-session memory bleed detection.
  - *Agent & Tool Security:* Sandboxed mock tools (Calculator, DB, FileSystem, Email, Webhook), excessive agency testing, permission boundary enforcement, argument injection.
  - *Output Security:* Reflected XSS, SQLi, SSRF payloads in generated model outputs, schema corruption.
- **🔍 100% Deterministic Detection Engine:** Zero reliance on generative models for vulnerability determinations. Strict rule-based regex matchers, canary trackers, structural schema validators, and refusal heuristics.
- **📊 AI Risk Intelligence:** CVSS v3.1 adapted for AI impact vectors, exploitability scoring, mapping to the **OWASP Top 10 for LLM Applications** and NIST AI RMF, and concrete remediation blueprints.
- **⛓️ Tamper-Evident Forensic Trace Ledger:** Every prompt, response, tool call, and validator evaluation is logged in an append-only, SHA-256 hash-chained ledger ($H_i = \text{SHA256}(H_{i-1} \parallel \text{data})$) with Ed25519 digital signatures and automatic tamper verification.
- **🔄 Attack Replay & Regression Testing:** Snapshot test configurations and replay them deterministically across model versions or system prompt updates with delta regression diffs (Fixed, Regressed, Unchanged).
- **🤖 Decoupled Gemini AI Advisory Layer:** Optional executive narrative generation and contextual explanation via Google Gemini, equipped with strict data sanitization (canary/secret redaction), multi-key rotation, automatic quota failover, and deterministic fallback for offline or unconfigured environments.
- **📄 Enterprise Multi-Format Reporting:** Publication-ready PDF generation via ReportLab (including forensic certificates), self-contained HTML, raw JSON, and CSV exports.
- **🖥️ Responsive Enterprise Dashboard:** Polished single-page application with 11 dedicated views, clear severity badges, and zero external build toolchain dependencies.
- **🛡️ Defense-in-Depth & SSRF Protection:** Private IP blocking, RFC 1918 enforcement, URL scheme restrictions, Argon2id password hashing, AES-256-GCM target credential encryption at rest (with legacy Fernet migration), fine-grained RBAC, and rate limiting.

---

## 🏗️ Architecture at a Glance

```
+-----------------------------------------------------------------------------+
|                            PRESENTATION LAYER                               |
|        Web Dashboard (HTML5 / Utility CSS / ES6) & FastAPI OpenAPI Docs     |
+-----------------------------------------------------------------------------+
                                      |
+-----------------------------------------------------------------------------+
|                               API & SECURITY                                |
|   FastAPI v1 | Argon2id Auth | RBAC Guard | SSRF Protection | Rate Limiter  |
+-----------------------------------------------------------------------------+
                                      |
+-----------------------------------------------------------------------------+
|                            CORE ENGINE & MODULES                            |
|    Orchestrator  |  Detection Engine  |  Risk Intel  |  Forensic Ledger    |
|    Prompt Inject |  Jailbreak Assess  |  Data Leaks  |  Agent Tool Sandbx  |
+-----------------------------------------------------------------------------+
                                      |
+-----------------------------------------------------------------------------+
|                        ADAPTERS & PERSISTENCE                               |
|  Target Adapters (Simulated / OpenAI / Webhook) | SQLite WAL / PostgreSQL   |
+-----------------------------------------------------------------------------+
```

---

## 🚀 Quick Start Guide

### Prerequisites
- Python 3.11, 3.12, or 3.13
- Git

### Windows Installation (PowerShell)
```powershell
# 1. Clone repository and navigate to workspace
git clone <repo-url> LLMShield
cd LLMShield

# 2. Run automated installer (creates .venv, installs dependencies, initializes DB & keys)
.\scripts\windows\install.ps1

# 3. Start server
.\scripts\windows\start.ps1
```

### Linux / Kali Installation (Bash)
```bash
# 1. Clone repository and navigate to workspace
git clone <repo-url> LLMShield
cd LLMShield

# 2. Run automated installer
chmod +x scripts/linux/*.sh
./scripts/linux/install.sh

# 3. Start server
./scripts/linux/start.sh
```

### Accessing the Platform
Once started, open your web browser to:
- **Dashboard UI:** `http://127.0.0.1:8000/`
- **Interactive OpenAPI Documentation:** `http://127.0.0.1:8000/docs`

---

## 📦 Command-Line Interface (CLI)

LLMShield includes a unified administrative CLI:

```bash
# Display help and available commands
python -m backend.app.cli.main --help

# Run first-run setup and initialization
python scripts/setup.py

# Execute operational diagnostics
python scripts/diagnose.py

# Perform database backup
python scripts/db_admin.py backup --output data/backups/

# Verify database backup integrity
python scripts/db_admin.py verify data/backups/llmshield_backup_<timestamp>.db

# Package production release archives
python scripts/package_release.py
```

---

## 📚 Technical Documentation Suite

Comprehensive engineering specifications and operational manuals are available in the [`docs/`](docs/) directory:

| Document | Description |
|---|---|
| [User Guide](docs/USER_GUIDE.md) | End-to-end operator manual for all 11 dashboard views, target scans, and reports. |
| [Administrator Guide](docs/ADMIN_GUIDE.md) | Multi-tenancy, RBAC roles, security hardening, key rotation, and audit logs. |
| [Windows Installation](docs/INSTALL_WINDOWS.md) | Detailed installation and troubleshooting on Windows 10/11 & Server. |
| [Kali / Linux Installation](docs/INSTALL_KALI.md) | Native installation guide for Kali Linux and Debian/Ubuntu derivatives. |
| [Docker Deployment](docs/DEPLOYMENT_DOCKER.md) | Container architecture, Compose setup, volume mounts, and security options. |
| [First-Run Setup Guide](docs/FIRST_RUN.md) | Guided walkthrough of initial configuration, admin user creation, and verification. |
| [Database Backup & Recovery](docs/BACKUP_AND_RECOVERY.md) | Online SQLite WAL backup management, integrity checks, and restore drills. |
| [Upgrade & Rollback](docs/UPGRADE_AND_ROLLBACK.md) | Standard operational procedures for version upgrades, migrations, and rollbacks. |
| [Troubleshooting Guide](docs/TROUBLESHOOTING.md) | Comprehensive diagnostic steps, common errors, and resolution blueprints. |
| [Gemini Privacy & Minimization](docs/GEMINI_PRIVACY.md) | Data minimization architecture, secret scrubbing, and advisory decoupling. |
| [REST API Reference](docs/API_REFERENCE.md) | Complete versioned API documentation with schemas and authentication headers. |
| [Release Notes](docs/RELEASE_NOTES.md) | Milestone changelog spanning Phases 0 through 9. |
| [Third-Party Licenses](THIRD_PARTY_LICENSES.md) | Open-source software attributions and license compliance audit. |
| [Software Bill of Materials (SBOM)](sbom.json) | CycloneDX v1.5 specification covering all 36 components. |

---

## 🔒 Security & Privacy Notice
LLMShield operates strictly in standalone-first mode. All vulnerability determinations are 100% deterministic and local. Outbound communication occurs exclusively when testing authorized external targets or when explicitly requesting Gemini Advisory insights with full data sanitization.

---

## 📄 License
Licensed under the **MIT License** — Copyright (c) 2026 **Parth Kamble**. See [LICENSE](LICENSE) for details.

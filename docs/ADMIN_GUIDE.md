# LLMShield Administrator Guide

This guide is intended for system administrators, DevSecOps engineers, and security leads responsible for installing, configuring, hardening, and maintaining the LLMShield platform.

---

## 1. Administrative Architecture & Responsibilities

LLMShield is designed with a standalone-first architecture. It runs natively on Windows, Linux (Debian, Ubuntu, Kali), or containerized environments without external cloud dependencies.

### Key Administrative Responsibilities:
- Managing tenant organizations and user accounts.
- Enforcing Role-Based Access Control (RBAC).
- Managing cryptographic platform keys (Ed25519) and signing authorities.
- Configuring database persistence, write-ahead logging (WAL), and automated backups.
- Monitoring system health, audit logs, and diagnostic telemetry.
- Maintaining network perimeter security and SSRF safeguards.

---

## 2. Organization & User Management (Multi-Tenancy)

LLMShield provides multi-tenant data isolation. All targets, assessments, findings, and evidence are scoped to an `organization_id`.

### Role-Based Access Control (RBAC) Matrix

| Permission / Action | ADMIN | OPERATOR | AUDITOR | VIEWER |
|---|:---:|:---:|:---:|:---:|
| System Diagnostics & Settings | ✅ | ❌ | ❌ | ❌ |
| User & Organization Administration | ✅ | ❌ | ❌ | ❌ |
| Create / Edit Targets & Grants | ✅ | ✅ | ❌ | ❌ |
| Launch Assessments & Replays | ✅ | ✅ | ❌ | ❌ |
| Update Finding Triage Status | ✅ | ✅ | ❌ | ❌ |
| Generate & Download Reports | ✅ | ✅ | ✅ | ✅ |
| View Findings & Risk Metrics | ✅ | ✅ | ✅ | ✅ |
| Verify Forensic Evidence Chain | ✅ | ✅ | ✅ | ✅ |
| View System Audit Logs | ✅ | ❌ | ✅ | ❌ |

### Creating Users via Administrative CLI:
```bash
# Register an operator account
python scripts/setup.py --create-user operator@corp.internal --role OPERATOR
```

---

## 3. Security Hardening & Environment Configuration

All core settings are configured via `.env` in the repository root. Ensure file permissions are restricted (`chmod 600 .env` on Linux, NTFS ACLs on Windows).

### Essential Configuration Directives:

```ini
# Environment mode (development / staging / production)
ENVIRONMENT=production

# Server binding
HOST=127.0.0.1
PORT=8000

# High-entropy secret key for JWT signing (Minimum 32 random bytes)
# Generate with: python -c "import secrets; print(secrets.token_urlsafe(32))"
SECRET_KEY=replace_with_a_cryptographically_secure_random_key_64_chars

# Database URL (SQLite WAL mode or PostgreSQL)
DATABASE_URL=sqlite+aiosqlite:///data/llmshield.db

# Access token lifetime in minutes
ACCESS_TOKEN_EXPIRE_MINUTES=60

# Rate Limiting Controls
RATE_LIMIT_ENABLED=true
RATE_LIMIT_AUTH_PER_MINUTE=20
RATE_LIMIT_SCANS_PER_MINUTE=30
RATE_LIMIT_API_PER_MINUTE=120

# SSRF Protection
SSRF_PROTECTION_ENABLED=true
ALLOWED_TARGET_SCHEMES=["http","https"]
BLOCKED_IP_RANGES=["127.0.0.0/8","10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","169.254.0.0/16","::1/128"]

# Logging & Rotation
LOG_LEVEL=INFO
LOG_FILE=data/logs/llmshield.log

# CORS Allowed Origins (Never use ["*"] in production)
CORS_ORIGINS=["http://127.0.0.1:8000","https://llmshield.corp.internal"]

# Optional Google Gemini Advisory API Keys (comma-separated for automatic rotation)
GEMINI_API_KEY=
```

### Password Hashing Parameters
LLMShield uses Argon2id with memory-hard parameters configured to exceed OWASP recommendations:
- Memory: 65,536 KiB (64 MiB)
- Iterations: 3 passes
- Parallelism: 4 threads
- Salt length: 16 bytes
- Hash length: 32 bytes

---

## 4. Cryptographic Key Management

LLMShield uses asymmetric Ed25519 cryptography to sign forensic assessment ledgers and report certificates.

### Platform Key Storage:
- Keys are generated automatically during first-run setup in `data/keys/`:
  - `data/keys/platform_ed25519.pem` (Private signing key, strict 0600 permissions)
  - `data/keys/platform_ed25519_pub.pem` (Public verification key)

### Rotating Platform Signing Keys:
1. Generate new Ed25519 key pair using the setup runner:
   ```bash
   python scripts/setup.py --rotate-signing-key
   ```
2. Existing signed ledgers retain their original signature metadata; new assessments use the newly generated key.
3. Old public keys are retained in `data/keys/historical/` for retrospective verification.

---

## 5. Logging, Log Rotation & Auditing

### Log Rotation:
LLMShield implements a `RotatingFileHandler` with strict size caps:
- **Maximum File Size:** 10 MB per file.
- **Backup Count:** 5 historical backups (`llmshield.log.1` through `llmshield.log.5`).
- **Secret Redaction:** Passwords, bearer tokens, API keys, canary tokens, and authorization headers are scrubbed using regex masking before emission.

### Audit Log Integrity:
All administrative actions, authentication attempts, target configuration changes, and scan launches are written to the database `audit_logs` table. Audit log records are append-only; update and delete operations are rejected at the ORM layer.

---

## 6. Database Maintenance & Backup Operations

LLMShield includes a dedicated database administration engine (`scripts/db_admin.py`).

### Automated Backup Scheduling:
To configure automated daily backups:

**Linux / Crontab (`crontab -e`):**
```bash
0 2 * * * cd /opt/llmshield && ./scripts/linux/backup.sh >/dev/null 2>&1
```

**Windows Task Scheduler (PowerShell):**
```powershell
$action = New-ScheduledTaskAction -Execute "PowerShell.exe" -Argument "-ExecutionPolicy Bypass -File D:\Projects\LLMShield\scripts\windows\backup.ps1"
$trigger = New-ScheduledTaskTrigger -Daily -At 2am
Register-ScheduledTask -Action $action -Trigger $trigger -TaskName "LLMShield-Daily-Backup" -Description "Daily consistent database backup"
```

### Emergency Restore Procedure:
In case of database failure or corrupted state:
```bash
# 1. Stop LLMShield service
./scripts/linux/stop.sh   # or .\scripts\windows\stop.ps1

# 2. Restore from verified backup (creates safety snapshot automatically)
python scripts/db_admin.py restore data/backups/llmshield_backup_20261125_100108.db

# 3. Verify health
python scripts/diagnose.py

# 4. Restart service
./scripts/linux/start.sh   # or .\scripts\windows\start.ps1
```

---

## 7. Operational Diagnostics

To verify system health, database revision, security headers, and key validity at any time:
```bash
python scripts/diagnose.py
```
Exit code `0` indicates `HEALTHY`. A non-zero exit code outputs specific remediation steps for any degraded component.

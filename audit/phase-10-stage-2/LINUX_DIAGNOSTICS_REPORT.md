# Phase 10 Stage 2G — Linux Operational Diagnostics & Health Inspection Audit

**Project:** LLMShield  
**Component:** `scripts/linux/diagnose.sh` & `backend/app/cli/diagnostics.py`  
**Execution Timestamp:** 2026-11-25 22:17:30 UTC+05:30  
**Audit Scope:** Host metrics, security posture, configuration integrity, secret redaction, exit code semantics  
**Status:** **VERIFIED & OPERATIONAL**

---

## 1. Executive Summary

The diagnostic subsystem for Linux / Kali environments was enhanced to combine host-level operating system inspections (kernel release, storage utilization, POSIX permissions, daemon process state) with deep application-level health evaluations (database connectivity, migration state, Ed25519 signing key verification, secret entropy).

The diagnostic workflow is strictly read-only, performs zero system modifications, redacts all sensitive values, and returns standard exit codes suitable for automated health monitoring.

---

## 2. Diagnostic Inspection Scope

| Diagnostic Check | Inspection Method | Target State | Failure Remediation |
| :--- | :--- | :--- | :--- |
| **OS & Kernel** | `/etc/os-release` & `uname -srm` | Modern Linux / Kali kernel | Informational |
| **Available Disk Space** | `df -h "${REPO_ROOT}"` | $\ge 500\text{ MB}$ free partition space | Free disk space before testing campaigns |
| **Sensitive File Permissions** | `stat` on `data/keys` & `.env` | `data/keys`: 700; `.env`: 600 | Run `chmod 700 data/keys && chmod 600 .env` |
| **Process Status** | PID check in `data/llmshield.pid` | Active daemon PID | Start via `./scripts/linux/start.sh --daemon` |
| **Runtime Environment** | Python version via `sys.version_info` | Python $\ge 3.11$ | Install Python 3.11+ |
| **SECRET_KEY Entropy** | Entropy analysis in `diagnostics.py` | Not default placeholder | Run `scripts/setup.py` to generate key |
| **Database Connectivity**| Sync engine query (`SELECT 1`) | Database accessible | Verify SQLite file or PostgreSQL instance |
| **Alembic Revisions** | Inspect `alembic_version` table | Migration head applied | Run `alembic upgrade head` |
| **Platform Signing Key** | Verify Ed25519 private key load | Valid 32-byte Ed25519 key | Run `scripts/setup.py` |
| **Advisory Intelligence**| Gemini client credential check | Configured or Fallback | Configure `GEMINI_API_KEY` (optional) |

---

## 3. Secret Redaction & Non-Destructive Behavior

- **Zero Secret Exposure:** Diagnostic logs display key length (e.g. `Custom cryptographically strong SECRET_KEY configured (43 chars)`) and public key hex digests, never private keys, tokens, or plaintext credentials.
- **Read-Only Invariance:** Running `./scripts/linux/diagnose.sh` does not modify tables, touch configuration files, or reset cryptographic keys.
- **Exit Codes:**
  - `0`: All core subsystems healthy or in acceptable degraded mode (e.g. offline advisory fallback).
  - `1`: Critical failures detected (missing database, missing signing keys, insecure production secrets).

---

## 4. Conclusion

The Linux diagnostic workflow provides comprehensive, secret-safe observability into LLMShield's operational posture on native Kali Linux installations.

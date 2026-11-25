# Phase 10 Stage 2E — Linux Data & Storage Security Hardening Audit

**Project:** LLMShield  
**Component:** Filesystem Permissions, Storage Security, Database Protection  
**Execution Timestamp:** 2026-11-25 22:16:30 UTC+05:30  
**Audit Scope:** POSIX access controls, SQLite WAL mode, private key protection, `.env` access  
**Status:** **VERIFIED & SECURED**

---

## 1. Executive Summary

Storage security controls were reviewed and hardened for native Linux / Kali deployment. All persistence locations—including SQLite databases, WAL files, Ed25519 platform private keys, database backups, and environment secret files—enforce least-privilege POSIX file access permissions to prevent unauthorized access by local unprivileged users.

---

## 2. Directory & Permission Matrix

| Path | Purpose | Required POSIX Mode | Enforced By | Security Rationale |
| :--- | :--- | :--- | :--- | :--- |
| `data/` | Root persistent data directory | `0700` (`drwx------`) | `install.sh`, `start.sh`, `setup_runner.py` | Prevents other local users from browsing database files |
| `data/keys/` | Cryptographic key vault | `0700` (`drwx------`) | `install.sh`, `crypto.py` | Dedicated boundary for platform signing keys |
| `data/keys/ed25519_platform.pem` | Ed25519 platform private key | `0600` (`-rw-------`) | `crypto.py`, `install.sh` | Cryptographic identity protection; strictly owner-readable |
| `.env` | Local configuration & secret keys | `0600` (`-rw-------`) | `install.sh`, `setup_runner.py` | Prevents credential exposure |
| `data/llmshield.db` | Primary SQLite database | `0600` (`-rw-------`) | `install.sh`, `restore.sh` | Relational audit log and evidence ledger protection |
| `data/llmshield.db-wal` | SQLite Write-Ahead Log | `0600` (`-rw-------`) | Inherited / `restore.sh` | Prevents uncommitted transaction inspection |
| `data/backups/` | Database backups repository | `0700` (`drwx------`) | `install.sh`, `backup.sh` | Restricts access to archived database snapshots |
| `data/logs/` | Operational log repository | `0700` (`drwx------`) | `install.sh`, `start.sh` | Contains operational traces (scrubbed of tokens) |

---

## 3. Database Engine Hardening

### 3.1 SQLite WAL Configuration
Under native Linux execution, SQLite utilizes Write-Ahead Logging (`PRAGMA journal_mode=WAL;`), synchronous normal (`PRAGMA synchronous=NORMAL;`), foreign key enforcement (`PRAGMA foreign_keys=ON;`), and busy timeouts (`PRAGMA busy_timeout=5000;`).
- Atomic writes: Transactions write to `-wal` without holding exclusive read locks.
- Concurrency: Multiple background readers can explore findings while the execution engine writes forensic audit traces.

### 3.2 PostgreSQL Support
- Connection credentials: Configured via `DATABASE_URL` in `.env` (`0600`).
- Driver: Synchronous `psycopg2-binary` (or async `asyncpg`) supported dynamically.
- Native libraries: Documented `libpq-dev` requirement for Debian/Kali environments.

---

## 4. Conclusion

The Linux data storage architecture provides rigorous defense-in-depth access controls, safeguarding cryptographic assets and relational audit logs against local multi-user security risks.

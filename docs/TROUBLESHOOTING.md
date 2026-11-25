# LLMShield — Troubleshooting & Operational Diagnostic Guide

This document catalogs common operational issues, diagnostic commands, and recovery steps.

---

## 1. Running Self-Diagnostics

Whenever an issue is suspected, run the non-destructive diagnostic command:
```bash
# Windows
.\scripts\windows\diagnose.ps1

# Linux
./scripts/linux/diagnose.sh

# Python CLI
python scripts/diagnose.py
```
This inspects database integrity, WAL mode, platform keys, and configuration without leaking secrets.

---

## 2. Common Issues & Solutions

### Issue 1: Port 8000 Already in Use
- **Symptom:** `OSError: [Errno 10048] error while attempting to bind on address ('127.0.0.1', 8000): only one usage of each socket address`
- **Resolution (Windows):**
  ```powershell
  .\scripts\windows\stop.ps1 -Port 8000
  ```
- **Resolution (Linux):**
  ```bash
  fuser -k 8000/tcp
  ```
- **Alternative:** Bind LLMShield to another port:
  ```powershell
  .\scripts\windows\start.ps1 -Port 8080
  ```

### Issue 2: SQLite `database is locked`
- **Symptom:** `sqlite3.OperationalError: database is locked`
- **Cause:** Database file was opened without Write-Ahead Logging (WAL) or `busy_timeout`.
- **Resolution:**
  Run `scripts/setup.py` to re-initialize SQLite in WAL mode:
  ```bash
  python scripts/setup.py
  ```
  Ensure multiple processes do not access the SQLite file across shared network drives (NFS/SMB), which do not support POSIX fcntl locks reliably.

### Issue 3: Insecure `SECRET_KEY` Warning
- **Symptom:** Diagnostics reports `[WARN] Development placeholder SECRET_KEY active.`
- **Resolution:**
  Generate a new secure random key:
  ```bash
  python -c "import secrets; print(secrets.token_hex(32))"
  ```
  Update `SECRET_KEY="..."` in `.env`.

### Issue 4: Target Connection Blocked by SSRF Policy
- **Symptom:** `SSRFProtectionViolation: Destination IP '127.0.0.1' is not globally routable.`
- **Cause:** Attempting to scan a target on `localhost`, `127.0.0.1`, or private RFC 1918 IPs in `EXTERNAL_DEFAULT` boundary.
- **Resolution:**
  Register the target with `network_boundary: INTERNAL_AUTHORIZED`, or set `DEVELOPER_LOCAL_MODE=true` in `.env` for local model testing. Cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`) remain unconditionally blocked in all modes.

# LLMShield — Database Backup & Disaster Recovery Guide

This guide details the procedures for backing up, verifying, and restoring LLMShield databases in both **SQLite (Standalone)** and **PostgreSQL (Enterprise)** deployments.

---

## 1. SQLite Backup Architecture (Online Backup API)

### Why Filesystem Copying Fails with WAL
In SQLite's Write-Ahead Logging (WAL) mode:
- Active transactions and modified database pages are written to `llmshield.db-wal` before being checkpointed into `llmshield.db`.
- Standard operating system file copy commands (`copy`, `cp`, `rsync`) do NOT copy `llmshield.db` and `llmshield.db-wal` atomically. If a write occurs mid-copy, the resulting backup file is corrupt or truncated.

### LLMShield Online Backup Mechanism
LLMShield uses Python's native `sqlite3.Connection.backup()` API (`scripts/db_admin.py` and `backend/app/db/recovery.py`):
1. **Atomic Locks:** Briefly acquires a shared read-lock on the live database.
2. **Page-by-Page Streaming:** Copies pages directly from both the main database and active WAL logs into a single standalone `.db` file.
3. **Automatic Integrity Verification:** Immediately runs `PRAGMA integrity_check` and `PRAGMA foreign_key_check` on the backup file.
4. **Manifest Generation:** Records file size, SHA-256 hash, table counts, and Alembic schema version into a companion JSON manifest.

---

## 2. Backup Operations

### Creating a Backup via CLI
```bash
# Windows
.\scripts\windows\backup.ps1 -Description "Pre-deployment checkpoint"

# Linux
./scripts/linux/backup.sh --desc "Pre-deployment checkpoint"

# Direct Python
python scripts/db_admin.py backup --desc "Manual snapshot"
```
The backup is saved to `data/backups/llmshield_backup_YYYYMMDD_HHMMSS.db` with a companion `.json` manifest.

### Listing Available Backups
```bash
python scripts/db_admin.py list
```

---

## 3. Backup Verification

Before restoring, always verify that the backup file is structurally intact:
```bash
python scripts/db_admin.py verify data/backups/llmshield_backup_20261125_100108.db
```
Validation checks:
- `PRAGMA integrity_check == 'ok'`
- Zero foreign key constraint violations (`PRAGMA foreign_key_check`)
- All 24+ core physical tables present
- SHA-256 integrity calculation

---

## 4. Disaster Recovery & Database Restoration

### Safe Restore Procedure
```bash
python scripts/db_admin.py restore data/backups/llmshield_backup_20261125_100108.db
```
### Safety Guarantees during Restore
1. **Pre-Restore Safety Snapshot:** Prior to modifying the active database, the system automatically creates a snapshot named `pre_restore_safety_snapshot_YYYYMMDD_HHMMSS.db`.
2. **Atomic In-Memory Replacement:** Uses SQLite's online backup API to write into the active file.
3. **WAL / SHM Cleanup:** Removes stale `-wal` and `-shm` sidecar files to prevent journal divergence.
4. **Post-Restore Integrity Check:** Verifies the active database after restoration and logs the result.

---

## 5. PostgreSQL Enterprise Backup & Recovery

For Docker Compose or external PostgreSQL deployments:

### Backing Up PostgreSQL
```bash
docker exec -t llmshield-db pg_dump -U llmshield -F c -b -v -f /tmp/llmshield.dump llmshield
docker cp llmshield-db:/tmp/llmshield.dump ./data/backups/llmshield_pg_backup.dump
```

### Restoring PostgreSQL
```bash
docker cp ./data/backups/llmshield_pg_backup.dump llmshield-db:/tmp/
docker exec -t llmshield-db pg_restore -U llmshield -d llmshield -v --clean /tmp/llmshield.dump
```

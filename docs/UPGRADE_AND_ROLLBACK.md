# LLMShield — Schema Upgrade, Migration & Rollback Guide

This guide documents the database migration and rollback architecture managed by **Alembic** in LLMShield.

---

## 1. Migration Architecture

Migrations reside in `backend/alembic/versions/` and are tracked by the `alembic_version` database table.

Current revision history:
1. `7b143006c75b` (Phase 1): `0001_initial_enterprise_schema` (17 physical tables).
2. `9a2b3c4d5e6f` (Phase 5): `0002_phase5_forensics_replay_regression` (6 physical tables).
3. `a1b2c3d4e5f6` (Phase 6): `0003_phase6_advisory` (`advisory_reports` table, 24 physical tables total).

---

## 2. Upgrading the Schema

To apply all pending migrations up to the latest version:
```bash
# Using Alembic directly
alembic upgrade head

# Or using the setup script
python scripts/setup.py
```

### Verifying Current Revision
```bash
alembic current
# Output should report:
# a1b2c3d4e5f6 (head)
```

---

## 3. Rollback Procedures

### Rolling Back One Revision
To revert the most recent migration:
```bash
alembic downgrade -1
```

### Rolling Back to a Specific Revision
```bash
alembic downgrade 9a2b3c4d5e6f
```

### Safety Rules Before Downgrading
1. **Always take a backup first:**
   ```bash
   python scripts/db_admin.py backup --desc "Pre-downgrade snapshot"
   ```
2. **Data Preservation:** Downgrading drops tables added in later revisions (e.g. `advisory_reports`). Ensure report archives or database backups are secured prior to issuing a downgrade.

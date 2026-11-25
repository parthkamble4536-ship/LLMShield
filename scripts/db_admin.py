#!/usr/bin/env python3
"""LLMShield Database Administration CLI.

Provides consistent WAL-safe database backup, integrity verification, safe restoration,
and backup history listing.

Usage:
    python scripts/db_admin.py backup [--desc DESCRIPTION] [--dest-dir DIR]
    python scripts/db_admin.py verify <backup_file_or_db>
    python scripts/db_admin.py restore <backup_file> [--no-snapshot]
    python scripts/db_admin.py list [--dest-dir DIR]
"""

import argparse
import json
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.app.db.recovery import DatabaseBackupManager


def main():
    parser = argparse.ArgumentParser(description="LLMShield Database Lifecycle & Recovery Tool")
    subparsers = parser.add_subparsers(dest="subcommand", help="Command to execute")

    # Backup command
    p_backup = subparsers.add_parser("backup", help="Create consistent database backup")
    p_backup.add_argument("--desc", default="", help="Optional description of the backup")
    p_backup.add_argument("--dest-dir", type=Path, default=None, help="Directory to save backup")
    p_backup.add_argument("--json", action="store_true", help="Output metadata in JSON format")

    # Verify command
    p_verify = subparsers.add_parser("verify", help="Verify database or backup integrity")
    p_verify.add_argument("target", type=Path, help="Path to database or backup file")
    p_verify.add_argument("--json", action="store_true", help="Output verification in JSON format")

    # Restore command
    p_restore = subparsers.add_parser("restore", help="Restore database from backup")
    p_restore.add_argument("backup_file", type=Path, help="Path to backup .db file")
    p_restore.add_argument("--no-snapshot", action="store_true", help="Skip pre-restore safety snapshot")

    # List command
    p_list = subparsers.add_parser("list", help="List available backups")
    p_list.add_argument("--dest-dir", type=Path, default=None, help="Directory to inspect")
    p_list.add_argument("--json", action="store_true", help="Output in JSON format")

    args = parser.parse_args()

    if not args.subcommand:
        parser.print_help()
        sys.exit(1)

    manager = DatabaseBackupManager(backup_dir=getattr(args, "dest_dir", None))

    if args.subcommand == "backup":
        try:
            meta = manager.create_backup(description=args.desc)
            if args.json:
                print(json.dumps(meta.to_dict(), indent=2))
            else:
                print("=" * 60)
                print("LLMShield Database Backup Created")
                print("=" * 60)
                print(f"File:       {meta.backup_filename}")
                print(f"Path:       {meta.backup_path}")
                print(f"Timestamp:  {meta.timestamp}")
                print(f"SHA-256:    {meta.sha256}")
                print(f"Size:       {meta.size_bytes:,} bytes")
                print(f"Tables:     {meta.table_count}")
                print(f"Integrity:  {meta.integrity_status}")
                print(f"Alembic:    {meta.alembic_version}")
                if meta.description:
                    print(f"Notes:      {meta.description}")
                print("=" * 60)
                print("[SUCCESS] Consistent backup saved and verified.")
        except Exception as e:
            print(f"[ERROR] Backup failed: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.subcommand == "verify":
        res = manager.verify_database_file(args.target)
        if args.json:
            data = {
                "file": str(args.target),
                "is_valid": res.is_valid,
                "integrity_check": res.integrity_check,
                "foreign_keys_ok": res.foreign_keys_ok,
                "table_count": res.table_count,
                "sha256": res.sha256,
                "error": res.error_message,
            }
            print(json.dumps(data, indent=2))
        else:
            print(f"Verifying: {args.target}")
            print(f"  Integrity Check:  {res.integrity_check}")
            print(f"  Foreign Keys:     {'PASS' if res.foreign_keys_ok else 'VIOLATIONS DETECTED'}")
            print(f"  Table Count:      {res.table_count}")
            print(f"  SHA-256:          {res.sha256}")
            if res.is_valid:
                print("[PASS] Database file is structurally valid and intact.")
            else:
                print(f"[FAIL] Verification failed: {res.error_message or res.integrity_check}")
        sys.exit(0 if res.is_valid else 1)

    elif args.subcommand == "restore":
        print(f"Restoring database from {args.backup_file}...")
        try:
            res = manager.restore_backup(
                args.backup_file,
                create_safety_snapshot=not args.no_snapshot,
            )
            if res.is_valid:
                print(f"[SUCCESS] Database restored successfully. Tables: {res.table_count}, Status: {res.integrity_check}")
                sys.exit(0)
            else:
                print(f"[FAIL] Restored database failed validation: {res.integrity_check}", file=sys.stderr)
                sys.exit(1)
        except Exception as e:
            print(f"[ERROR] Restore failed: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.subcommand == "list":
        backups = manager.list_backups()
        if args.json:
            print(json.dumps(backups, indent=2))
        else:
            print("=" * 70)
            print("Available LLMShield Database Backups")
            print("=" * 70)
            if not backups:
                print("No backups found.")
            for b in backups:
                fname = b.get("backup_filename", "unknown")
                ts = b.get("timestamp", "")
                sz = b.get("size_bytes", 0)
                tables = b.get("table_count", "-")
                sha = b.get("sha256", "")[:12]
                print(f"{fname:36} | {ts[:19]} | {sz:>8} B | {tables:>2} tbls | {sha}...")
            print("=" * 70)


if __name__ == "__main__":
    main()

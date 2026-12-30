"""LLMShield Unified CLI Entrypoint.

Provides administration, setup, diagnostics, database management, and server execution.

Usage:
    llmshield setup [--force-env]
    llmshield diagnostics [--json]
    llmshield db [backup|verify|restore|list]
    llmshield serve [--host HOST] [--port PORT] [--reload]
    llmshield version
"""

import argparse
import json
import sys

from backend.app.cli.diagnostics import run_diagnostics
from backend.app.cli.setup_runner import run_full_setup
from backend.app.core.config import settings
from backend.app.db.recovery import DatabaseBackupManager
from backend.app.db.session import SyncSessionLocal
from backend.app.services.target_service import migrate_stored_target_credentials


def cmd_setup(args: argparse.Namespace) -> None:
    """Execute first-run setup."""
    result = run_full_setup(force_env=args.force_env)
    for step in result.steps:
        print(f"[{step.status:^8}] {step.name:32} : {step.detail}")
    if result.success:
        print("\n[SUCCESS] Setup completed successfully.")
        sys.exit(0)
    else:
        print("\n[FAILURE] Setup failed with errors:")
        for err in result.errors:
            print(f"  - {err}")
        sys.exit(1)


def cmd_diagnostics(args: argparse.Namespace) -> None:
    """Run operational diagnostics."""
    report = run_diagnostics()
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print("=" * 70)
        print("LLMShield Operational Diagnostics & Health Check")
        print("=" * 70)
        for c in report.checks:
            print(f"[{c.status:^6}] {c.name:30} : {c.detail}")
        print("=" * 70)
        print(f"Overall Status: {report.overall_status}")
    sys.exit(0 if report.overall_status in ("HEALTHY", "DEGRADED") else 1)


def cmd_db(args: argparse.Namespace) -> None:
    """Manage database backup and recovery."""
    manager = DatabaseBackupManager()
    action = args.db_action

    if action == "backup":
        meta = manager.create_backup(description=getattr(args, "desc", ""))
        print(f"[SUCCESS] Backup created: {meta.backup_filename} ({meta.size_bytes:,} bytes, SHA-256: {meta.sha256[:12]}...)")
    elif action == "verify":
        res = manager.verify_database_file(args.target)
        print(f"Target: {args.target} | Status: {res.integrity_check} | Tables: {res.table_count}")
        sys.exit(0 if res.is_valid else 1)
    elif action == "restore":
        res = manager.restore_backup(args.target, create_safety_snapshot=not args.no_snapshot)
        print(f"[SUCCESS] Database restored from {args.target.name}. Tables: {res.table_count}")
    elif action == "list":
        backups = manager.list_backups()
        for b in backups:
            print(f"  {b.get('backup_filename', 'unknown'):36} | {b.get('timestamp', '')[:19]} | {b.get('size_bytes', 0)} B")
    elif action == "migrate-credentials":
        session = SyncSessionLocal()
        try:
            summary = migrate_stored_target_credentials(session)
            session.commit()
            print(
                f"[SUCCESS] Credential migration complete: total={summary['total']}, "
                f"migrated={summary['migrated']}, already_aes256_gcm={summary['already_aes256_gcm']}"
            )
        finally:
            session.close()
    else:
        print("Unknown db action. Use: backup, verify, restore, list, migrate-credentials", file=sys.stderr)
        sys.exit(1)


def cmd_serve(args: argparse.Namespace) -> None:
    """Start the Uvicorn ASGI server."""
    import uvicorn
    host = args.host or settings.HOST
    port = args.port or settings.PORT
    print(f"Starting {settings.APP_NAME} on http://{host}:{port}...")
    uvicorn.run(
        "backend.app.main:app",
        host=host,
        port=port,
        reload=args.reload,
        log_level=settings.LOG_LEVEL.lower(),
    )


def cmd_version(args: argparse.Namespace) -> None:
    """Display platform version and environment."""
    print(f"{settings.APP_NAME} v{settings.APP_VERSION} (Environment: {settings.ENVIRONMENT})")


def main() -> None:
    """Main CLI dispatcher."""
    parser = argparse.ArgumentParser(prog="llmshield", description="LLMShield Enterprise CLI")
    subparsers = parser.add_subparsers(dest="command", help="Command to run")

    # setup
    p_setup = subparsers.add_parser("setup", help="Initialize configuration, directories, and database")
    p_setup.add_argument("--force-env", action="store_true", help="Overwrite existing .env file")
    p_setup.set_defaults(func=cmd_setup)

    # diagnostics
    p_diag = subparsers.add_parser("diagnostics", aliases=["doctor"], help="Inspect system health and configuration")
    p_diag.add_argument("--json", action="store_true", help="Output report in JSON")
    p_diag.set_defaults(func=cmd_diagnostics)

    # db
    p_db = subparsers.add_parser("db", help="Database backup, verify, and restore")
    db_subs = p_db.add_subparsers(dest="db_action", help="DB action")

    p_db_backup = db_subs.add_parser("backup", help="Create consistent backup")
    p_db_backup.add_argument("--desc", default="", help="Backup description")

    p_db_verify = db_subs.add_parser("verify", help="Verify backup integrity")
    p_db_verify.add_argument("target", help="Database or backup path")

    p_db_restore = db_subs.add_parser("restore", help="Restore from backup")
    p_db_restore.add_argument("target", help="Backup path to restore")
    p_db_restore.add_argument("--no-snapshot", action="store_true", help="Skip pre-restore snapshot")

    p_db_list = db_subs.add_parser("list", help="List backups")
    db_subs.add_parser("migrate-credentials", help="Migrate legacy Fernet credentials to AES-256-GCM")
    p_db.set_defaults(func=cmd_db)

    # serve
    p_serve = subparsers.add_parser("serve", help="Run LLMShield web application")
    p_serve.add_argument("--host", default=None, help="Host to bind to")
    p_serve.add_argument("--port", type=int, default=None, help="Port to bind to")
    p_serve.add_argument("--reload", action="store_true", help="Enable live auto-reload for development")
    p_serve.set_defaults(func=cmd_serve)

    # version
    p_ver = subparsers.add_parser("version", help="Display version info")
    p_ver.set_defaults(func=cmd_version)

    args = parser.parse_args()
    if not hasattr(args, "func"):
        parser.print_help()
        sys.exit(1)

    args.func(args)


if __name__ == "__main__":
    main()

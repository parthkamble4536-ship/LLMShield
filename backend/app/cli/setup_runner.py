"""First-run setup, directory initialization, environment generation, and database provisioning."""

from dataclasses import dataclass, field
import os
from pathlib import Path
import secrets
import stat
import sys
from typing import Any

from alembic import command
from alembic.config import Config
from sqlalchemy import text

from backend.app.core.config import settings
from backend.app.core.crypto import (
    get_or_create_platform_signing_key,
    public_key_to_hex,
)
from backend.app.core.logging import logger
from backend.app.db.session import (
    SyncSessionLocal,
    init_sqlite_file_database,
    sync_engine,
)
from backend.app.services.organization_service import seed_system_roles_and_permissions
from backend.app.services.target_service import migrate_stored_target_credentials

REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent


@dataclass
class SetupStepResult:
    name: str
    status: str  # OK, SKIPPED, WARNING, FAILED
    detail: str


@dataclass
class SetupResult:
    success: bool
    steps: list[SetupStepResult] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def check_python_version() -> SetupStepResult:
    """Ensure Python runtime is >= 3.11."""
    major, minor = sys.version_info.major, sys.version_info.minor
    if (major, minor) < (3, 11):
        return SetupStepResult(
            name="Python Version Check",
            status="FAILED",
            detail=f"Python 3.11+ is required. Found Python {major}.{minor}.{sys.version_info.micro}",
        )
    return SetupStepResult(
        name="Python Version Check",
        status="OK",
        detail=f"Python {major}.{minor}.{sys.version_info.micro} supported.",
    )


def initialize_directories(base_dir: Path | None = None) -> list[SetupStepResult]:
    """Create essential data, keys, backup, and log directories with secure permissions."""
    results = []
    root = base_dir or REPO_ROOT
    data_dir = root / "data"
    keys_dir = data_dir / "keys"
    backups_dir = data_dir / "backups"
    logs_dir = data_dir / "logs"

    for d in [data_dir, keys_dir, backups_dir, logs_dir]:
        d.mkdir(parents=True, exist_ok=True)
        # Apply restrictive permissions (0700) on POSIX
        if os.name == "posix":
            try:
                os.chmod(d, stat.S_IRWXU)
            except OSError:
                pass
        results.append(
            SetupStepResult(
                name=f"Directory: {d.name}",
                status="OK",
                detail=f"Created / verified at {d}",
            )
        )
    return results


def initialize_environment_file(env_path: Path | None = None, force: bool = False) -> SetupStepResult:
    """Generate .env from .env.example with secure random SECRET_KEY if absent."""
    target_env = env_path or (REPO_ROOT / ".env")
    example_env = REPO_ROOT / ".env.example"

    if target_env.exists() and not force:
        return SetupStepResult(
            name="Environment Configuration (.env)",
            status="SKIPPED",
            detail=f"Existing .env preserved at {target_env} (use --force to overwrite).",
        )

    if not example_env.exists():
        return SetupStepResult(
            name="Environment Configuration (.env)",
            status="WARNING",
            detail=".env.example template not found. Default settings will be used.",
        )

    # Read template and inject cryptographically secure secrets
    with open(example_env, "r", encoding="utf-8") as f:
        content = f.read()

    new_secret_key = secrets.token_hex(32)
    # Replace the insecure dev key placeholder with the random secret
    if "insecure-dev-secret-key-change-in-production-min32chars" in content:
        content = content.replace("insecure-dev-secret-key-change-in-production-min32chars", new_secret_key)
    else:
        content += f'\nSECRET_KEY="{new_secret_key}"\n'

    with open(target_env, "w", encoding="utf-8") as f:
        f.write(content)

    if os.name == "posix":
        try:
            os.chmod(target_env, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass

    return SetupStepResult(
        name="Environment Configuration (.env)",
        status="OK",
        detail=f"Created new .env with cryptographically random SECRET_KEY at {target_env}.",
    )


def initialize_database(alembic_ini_path: Path | None = None) -> SetupStepResult:
    """Initialize SQLite WAL mode and apply Alembic migrations to head."""
    # 1. SQLite WAL mode
    if settings.is_sqlite:
        init_sqlite_file_database(settings.DATABASE_SYNC_URL)

    # 2. Run Alembic upgrade head
    ini_file = alembic_ini_path or (REPO_ROOT / "alembic.ini")
    if not ini_file.exists():
        return SetupStepResult(
            name="Database Migrations",
            status="FAILED",
            detail=f"alembic.ini not found at {ini_file}",
        )

    try:
        alembic_cfg = Config(str(ini_file))
        alembic_cfg.set_main_option("script_location", str(REPO_ROOT / "backend" / "alembic"))
        command.upgrade(alembic_cfg, "head")
        return SetupStepResult(
            name="Database Migrations",
            status="OK",
            detail="Alembic schema migrated successfully to head revision.",
        )
    except Exception as e:
        logger.error(f"Database migration failed: {e}", exc_info=True)
        return SetupStepResult(
            name="Database Migrations",
            status="FAILED",
            detail=f"Migration failed: {e}",
        )


def initialize_signing_key(key_path: Path | None = None) -> SetupStepResult:
    """Generate or verify platform Ed25519 asymmetric signing key."""
    target_key = key_path or Path(settings.SIGNING_KEY_PATH)
    try:
        sk = get_or_create_platform_signing_key(str(target_key))
        pub_hex = public_key_to_hex(sk.public_key())
        return SetupStepResult(
            name="Platform Signing Key",
            status="OK",
            detail=f"Ed25519 signing key active (Public: {pub_hex[:16]}...)",
        )
    except Exception as e:
        return SetupStepResult(
            name="Platform Signing Key",
            status="FAILED",
            detail=f"Failed to initialize Ed25519 key: {e}",
        )


def seed_rbac() -> SetupStepResult:
    """Seed system roles, permissions, and initial security catalog."""
    session = SyncSessionLocal()
    try:
        seed_system_roles_and_permissions(session)
        migrate_stored_target_credentials(session)
        session.commit()
        return SetupStepResult(
            name="System RBAC Seeding",
            status="OK",
            detail="Default roles (SYSTEM_ADMIN, AUDITOR, VIEWER) verified and seeded.",
        )
    except Exception as e:
        session.rollback()
        return SetupStepResult(
            name="System RBAC Seeding",
            status="FAILED",
            detail=f"RBAC seeding error: {e}",
        )
    finally:
        session.close()


def run_database_self_check() -> SetupStepResult:
    """Verify database connection and execute simple query."""
    try:
        with sync_engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return SetupStepResult(
            name="Database Connectivity Check",
            status="OK",
            detail="Successfully executed SELECT 1 test query.",
        )
    except Exception as e:
        return SetupStepResult(
            name="Database Connectivity Check",
            status="FAILED",
            detail=f"Connection test failed: {e}",
        )


def run_full_setup(
    base_dir: Path | None = None,
    force_env: bool = False,
) -> SetupResult:
    """Execute complete, idempotent first-run setup sequence."""
    result = SetupResult(success=True)

    # 1. Python version check
    py_check = check_python_version()
    result.steps.append(py_check)
    if py_check.status == "FAILED":
        result.success = False
        result.errors.append(py_check.detail)
        return result

    # 2. Directories
    dir_steps = initialize_directories(base_dir)
    result.steps.extend(dir_steps)

    # 3. Environment configuration
    env_step = initialize_environment_file(force=force_env)
    result.steps.append(env_step)

    # 4. Database initialization & migrations
    db_step = initialize_database()
    result.steps.append(db_step)
    if db_step.status == "FAILED":
        result.success = False
        result.errors.append(db_step.detail)

    # 5. Signing key
    key_step = initialize_signing_key()
    result.steps.append(key_step)
    if key_step.status == "FAILED":
        result.success = False
        result.errors.append(key_step.detail)

    # 6. RBAC Seeding
    rbac_step = seed_rbac()
    result.steps.append(rbac_step)
    if rbac_step.status == "FAILED":
        result.success = False
        result.errors.append(rbac_step.detail)

    # 7. Connectivity self-check
    check_step = run_database_self_check()
    result.steps.append(check_step)
    if check_step.status == "FAILED":
        result.success = False
        result.errors.append(check_step.detail)

    return result

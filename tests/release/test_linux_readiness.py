"""Automated tests for Linux & Kali deployment readiness, shell scripts, and recovery safety.

Validates Stage 2 requirements:
- Shell script integrity, shebangs, strict mode, and command structures
- Process lifecycle tracking and graceful stop logic
- Backup pre-verification, corruption detection, and restoration safety
- Directory and environment idempotency in isolated test fixtures
- Secret redaction during diagnostic checks
"""

import hashlib
from pathlib import Path
import sqlite3
import tempfile
import pytest

from backend.app.cli.diagnostics import run_diagnostics
from backend.app.cli.setup_runner import (
    initialize_directories,
    initialize_environment_file,
)
from backend.app.db.recovery import DatabaseBackupManager

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SCRIPTS_LINUX = REPO_ROOT / "scripts" / "linux"


class TestLinuxScriptIntegrity:
    """Verifies existence, shebangs, error trapping, and security patterns in Linux shell scripts."""

    EXPECTED_SCRIPTS = [
        "install.sh",
        "start.sh",
        "stop.sh",
        "diagnose.sh",
        "backup.sh",
        "restore.sh",
    ]

    def test_all_expected_linux_scripts_exist(self):
        for script_name in self.EXPECTED_SCRIPTS:
            script_path = SCRIPTS_LINUX / script_name
            assert script_path.exists(), f"Required script missing: {script_name}"
            assert script_path.is_file(), f"Path is not a regular file: {script_name}"
            assert script_path.stat().st_size > 0, f"Script is empty: {script_name}"

    def test_shebang_and_strict_error_trapping(self):
        for script_name in self.EXPECTED_SCRIPTS:
            script_path = SCRIPTS_LINUX / script_name
            content = script_path.read_text(encoding="utf-8")
            lines = [line.strip() for line in content.splitlines() if line.strip()]
            assert len(lines) >= 2, f"Script {script_name} has insufficient content"
            assert lines[0] == "#!/usr/bin/env bash", f"{script_name} missing standard bash shebang"
            assert "set -euo pipefail" in content, f"{script_name} missing strict mode: set -euo pipefail"

    def test_install_script_safeguards(self):
        content = (SCRIPTS_LINUX / "install.sh").read_text(encoding="utf-8")
        # Prerequisite checks
        assert "command -v python3" in content, "install.sh must check for python3 binary"
        assert "import venv" in content, "install.sh must verify python3-venv (PEP 668)"
        assert "chmod 700" in content, "install.sh must enforce restrictive directory permissions (0700)"
        assert "chmod 600" in content, "install.sh must enforce restrictive file permissions (0600 on secrets)"
        assert "*.key" in content, "install.sh must secure .key signing files"
        assert "scripts/setup.py" in content, "install.sh must invoke setup runner"

        pyproject_content = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        assert "[tool.setuptools.packages.find]" in pyproject_content
        assert 'include = ["backend*"]' in pyproject_content

    def test_start_script_safeguards(self):
        content = (SCRIPTS_LINUX / "start.sh").read_text(encoding="utf-8")
        assert "data/logs" in content, "start.sh must create data/logs directory before redirection"
        assert "llmshield.pid" in content, "start.sh must manage PID file"
        assert "--daemon" in content, "start.sh must support background daemon execution"
        assert "kill -0" in content, "start.sh must verify PID liveliness post-launch"
        assert "is_pid_active" in content, "start.sh must ignore zombie PIDs"
        assert "/health" in content, "start.sh --daemon must wait for HTTP health readiness"
        assert "uvicorn backend.app.main:app" in content, "start.sh must launch standard uvicorn ASGI entrypoint"

    def test_stop_script_safeguards(self):
        content = (SCRIPTS_LINUX / "stop.sh").read_text(encoding="utf-8")
        assert "llmshield.pid" in content, "stop.sh must read data/llmshield.pid"
        assert "SIGTERM" in content or "kill -TERM" in content, "stop.sh must issue graceful SIGTERM"
        assert "SIGKILL" in content or "kill -KILL" in content, "stop.sh must support escalation to SIGKILL on timeout"
        assert "rm -f" in content, "stop.sh must clean up PID file after process termination"
        assert "is_llmshield_process" in content, "stop.sh must verify process identity to avoid killing unrelated apps"
        assert "is_pid_active" in content, "stop.sh must handle zombie processes cleanly"

    def test_diagnose_script_safeguards(self):
        content = (SCRIPTS_LINUX / "diagnose.sh").read_text(encoding="utf-8")
        assert "uname" in content, "diagnose.sh must report host kernel and architecture"
        assert "scripts/diagnose.py" in content, "diagnose.sh must delegate to operational diagnostics"
        assert "data/keys" in content, "diagnose.sh must verify sensitive file permissions"

    def test_restore_script_safeguards(self):
        content = (SCRIPTS_LINUX / "restore.sh").read_text(encoding="utf-8")
        assert "verify" in content, "restore.sh must verify backup integrity prior to restore"
        assert "--yes" in content or "-y" in content, "restore.sh must support confirmation guard"
        assert "chmod 600" in content, "restore.sh must harden permissions on restored database"


class TestLinuxIdempotencyAndConfig:
    """Tests directory and environment initialization idempotency in isolated test environments."""

    def test_directory_initialization_idempotency(self, tmp_path: Path):
        # First initialization
        res1 = initialize_directories(tmp_path)
        assert all(r.status == "OK" for r in res1)
        assert (tmp_path / "data" / "keys").is_dir()
        assert (tmp_path / "data" / "backups").is_dir()
        assert (tmp_path / "data" / "logs").is_dir()

        # Second initialization must be idempotent
        res2 = initialize_directories(tmp_path)
        assert all(r.status == "OK" for r in res2)
        assert len(res1) == len(res2)

    def test_environment_file_preservation(self, tmp_path: Path):
        env_file = tmp_path / ".env"
        env_file.write_text("SECRET_KEY=original-custom-secret-key-preserved\n", encoding="utf-8")

        # Without force: must preserve existing file
        res = initialize_environment_file(env_path=env_file, force=False)
        assert res.status == "SKIPPED"
        assert "original-custom-secret-key-preserved" in env_file.read_text(encoding="utf-8")

        # With force: must overwrite with secure random secret
        res_force = initialize_environment_file(env_path=env_file, force=True)
        assert res_force.status == "OK"
        new_content = env_file.read_text(encoding="utf-8")
        assert "original-custom-secret-key-preserved" not in new_content
        assert "SECRET_KEY=" in new_content


class TestIsolatedDatabaseRecoveryLifecycle:
    """Tests atomic backup, cryptographic verification, tamper detection, and pre-restore snapshots."""

    def test_backup_and_safe_restore_cycle(self, tmp_path: Path):
        db_path = tmp_path / "data" / "llmshield.db"
        db_path.parent.mkdir(parents=True, exist_ok=True)
        backup_dir = tmp_path / "data" / "backups"
        backup_dir.mkdir(parents=True, exist_ok=True)

        # 1. Initialize SQLite database with test schema
        conn = sqlite3.connect(str(db_path))
        conn.execute("CREATE TABLE test_records (id INTEGER PRIMARY KEY, note TEXT);")
        conn.execute("INSERT INTO test_records (note) VALUES ('Initial State 2026');")
        conn.commit()
        conn.close()

        manager = DatabaseBackupManager(
            db_url=f"sqlite:///{db_path}",
            backup_dir=backup_dir,
        )

        # 2. Create atomic backup
        meta = manager.create_backup(description="Automated Linux verification backup")
        assert meta.is_valid is True
        assert meta.integrity_status == "ok"
        assert meta.table_count >= 1
        backup_file = Path(meta.backup_path)
        assert backup_file.exists()

        # 3. Verify backup file verification routine
        verif = manager.verify_database_file(backup_file)
        assert verif.is_valid is True
        assert verif.integrity_check == "ok"
        assert verif.foreign_keys_ok is True

        # 4. Tamper detection: Corrupt a duplicate backup and verify rejection
        corrupted_file = backup_dir / "corrupted_backup.db"
        corrupted_file.write_bytes(b"THIS_IS_CORRUPTED_GARBAGE_NOT_A_VALID_SQLITE_DATABASE_HEADER")
        corrupted_verif = manager.verify_database_file(corrupted_file)
        assert corrupted_verif.is_valid is False
        assert corrupted_verif.error_message is not None

        # 5. Modify active database
        conn = sqlite3.connect(str(db_path))
        conn.execute("INSERT INTO test_records (note) VALUES ('Unsaved Ephemeral Record');")
        conn.commit()
        conn.close()

        # 6. Execute safe restore from backup
        restore_res = manager.restore_backup(backup_file, create_safety_snapshot=True)
        assert restore_res.is_valid is True

        # 7. Verify pre-restore safety snapshot was created
        safety_snapshots = list(backup_dir.glob("pre_restore_safety_snapshot_*.db"))
        assert len(safety_snapshots) >= 1

        # 8. Verify restored state matches original backup
        conn = sqlite3.connect(str(db_path))
        rows = conn.execute("SELECT note FROM test_records;").fetchall()
        conn.close()
        notes = [r[0] for r in rows]
        assert "Initial State 2026" in notes
        assert "Unsaved Ephemeral Record" not in notes


class TestDiagnosticsSanitization:
    """Verifies that operational diagnostics run cleanly without leaking secrets."""

    def test_diagnostics_never_discloses_secrets(self):
        report = run_diagnostics()
        assert report.overall_status in ("HEALTHY", "DEGRADED")
        assert len(report.checks) >= 5

        for check in report.checks:
            # Sensitive keys or tokens must never appear in diagnostic details
            detail = check.detail.lower()
            assert "sk-" not in detail, "Raw API token detected in diagnostic details"
            assert "private_key" not in detail, "Private key detected in diagnostic details"
            assert "-----begin" not in detail, "PEM block detected in diagnostic details"

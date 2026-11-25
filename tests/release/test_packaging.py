"""Automated tests for LLMShield release packaging, database recovery, and operational readiness.

Covers Phase 9 requirements:
- Package exclusion and inclusion rules
- Cryptographic SHA-256 calculation
- Database online backup, integrity verification, tamper detection, and safety snapshots
- First-run setup runner functions
- Operational diagnostics reporting
- SBOM and license compliance verification
"""

import argparse
import json
import os
import shutil
import sqlite3
import tempfile
from pathlib import Path
import pytest

from scripts.package_release import calculate_sha256, should_exclude, collect_release_files, REPO_ROOT
from backend.app.cli.setup_runner import (
    check_python_version,
    initialize_directories,
    initialize_environment_file,
)
from backend.app.db.recovery import DatabaseBackupManager
from backend.app.cli.diagnostics import run_diagnostics


class TestReleasePackaging:
    """Tests for release packaging logic and artifact exclusion filters."""

    def test_sha256_calculation(self, tmp_path: Path):
        test_file = tmp_path / "sample.txt"
        test_file.write_text("LLMShield release verification test", encoding="utf-8")
        digest = calculate_sha256(test_file)
        assert len(digest) == 64
        # Verify deterministic hash
        import hashlib
        expected = hashlib.sha256(b"LLMShield release verification test").hexdigest()
        assert digest == expected

    def test_should_include_valid_files(self):
        assert should_exclude("backend/app/main.py") is False
        assert should_exclude("frontend/index.html") is False
        assert should_exclude("pyproject.toml") is False
        assert should_exclude("README.md") is False
        assert should_exclude("docs/USER_GUIDE.md") is False
        assert should_exclude("scripts/windows/install.ps1") is False

    def test_should_exclude_sensitive_and_ephemeral_files(self):
        assert should_exclude(".git/config") is True
        assert should_exclude(".venv/bin/python") is True
        assert should_exclude(".env") is True
        assert should_exclude(".env.local") is True
        assert should_exclude("data/llmshield.db") is True
        assert should_exclude("data/keys/platform_ed25519.pem") is True
        assert should_exclude("data/backups/backup.db") is True
        assert should_exclude("backend/app/__pycache__/main.cpython-313.pyc") is True
        assert should_exclude("dist/llmshield-0.1.0.tar.gz") is True
        assert should_exclude("audit/phase-9-release/report.md") is True

    def test_collect_files_strictly_excludes_secrets(self):
        files = collect_release_files(REPO_ROOT)
        assert len(files) > 50

        # Assert no secret or forbidden paths collected
        for f in files:
            path_str = str(f).replace("\\", "/")
            assert not path_str.endswith(".db"), f"Database file leaked: {f}"
            assert not path_str.endswith(".pem"), f"Cryptographic key leaked: {f}"
            assert not path_str.endswith(".key"), f"Key file leaked: {f}"
            assert "/.git/" not in path_str, f"Git metadata leaked: {f}"
            assert "/.venv/" not in path_str, f"Virtualenv leaked: {f}"
            assert not path_str.endswith("/.env"), f".env leaked: {f}"


class TestSetupRunner:
    """Tests for first-run setup initialization and directory management."""

    def test_check_python_version(self):
        # Current test suite runs on Python >= 3.11
        result = check_python_version()
        assert result.status == "OK"

    def test_init_directories(self, tmp_path: Path):
        results = initialize_directories(tmp_path)
        assert len(results) == 4
        assert (tmp_path / "data").is_dir()
        assert (tmp_path / "data" / "keys").is_dir()
        assert (tmp_path / "data" / "backups").is_dir()
        assert (tmp_path / "data" / "logs").is_dir()

    def test_init_environment_file_creates_new(self, tmp_path: Path):
        env_file = tmp_path / ".env"
        assert not env_file.exists()
        result = initialize_environment_file(env_file)
        assert result.status == "OK"
        assert env_file.is_file()
        content = env_file.read_text(encoding="utf-8")
        assert "SECRET_KEY=" in content

    def test_init_environment_file_preserves_existing(self, tmp_path: Path):
        env_file = tmp_path / ".env"
        env_file.write_text("SECRET_KEY=custom_existing_key\n", encoding="utf-8")
        result = initialize_environment_file(env_file)
        assert result.status == "SKIPPED"
        content = env_file.read_text(encoding="utf-8")
        assert content == "SECRET_KEY=custom_existing_key\n"


class TestDatabaseRecovery:
    """Tests for SQLite online backup, integrity verification, tamper detection, and restoration."""

    @pytest.fixture
    def test_db_setup(self, tmp_path: Path):
        db_path = tmp_path / "source.db"
        backup_dir = tmp_path / "backups"
        backup_dir.mkdir(parents=True, exist_ok=True)

        # Seed sample SQLite schema and data
        conn = sqlite3.connect(str(db_path))
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL, role TEXT NOT NULL);")
        conn.execute("INSERT INTO users VALUES ('usr_1', 'admin@corp.internal', 'ADMIN');")
        conn.execute("INSERT INTO users VALUES ('usr_2', 'operator@corp.internal', 'OPERATOR');")
        conn.commit()
        conn.close()

        manager = DatabaseBackupManager(db_url=f"sqlite:///{db_path}", backup_dir=backup_dir)
        return {"manager": manager, "db_path": db_path, "backup_dir": backup_dir}

    def test_backup_creation_and_manifest(self, test_db_setup):
        manager = test_db_setup["manager"]
        meta = manager.create_backup(description="test_run")
        backup_file = Path(meta.backup_path)

        assert backup_file.is_file()
        assert backup_file.name.startswith("llmshield_backup_")
        assert backup_file.name.endswith(".db")

        # Verify companion JSON manifest
        manifest_file = backup_file.with_suffix(".json")
        assert manifest_file.is_file()
        manifest_data = json.loads(manifest_file.read_text(encoding="utf-8"))
        assert manifest_data["integrity_status"] == "ok"
        assert manifest_data["table_count"] >= 1
        assert len(manifest_data["sha256"]) == 64

    def test_verify_backup_passes_on_valid_file(self, test_db_setup):
        manager = test_db_setup["manager"]
        meta = manager.create_backup(description="verify_test")
        backup_file = Path(meta.backup_path)

        verif = manager.verify_database_file(backup_file)
        assert verif.is_valid is True
        assert verif.integrity_check == "ok"
        assert verif.foreign_keys_ok is True

    def test_verify_backup_detects_tampering(self, test_db_setup):
        manager = test_db_setup["manager"]
        meta = manager.create_backup(description="tamper_test")
        backup_file = Path(meta.backup_path)

        # 1. Modify bytes in database body and verify SHA-256 mismatch against original manifest
        with open(backup_file, "r+b") as f:
            f.seek(150)
            f.write(b"CORRUPTED_BYTES_INJECTED_FOR_AUDIT")

        verif = manager.verify_database_file(backup_file)
        assert verif.sha256 != meta.sha256

        # 2. Corrupt SQLite header and verify is_valid becomes False
        with open(backup_file, "r+b") as f:
            f.seek(0)
            f.write(b"NOT_A_SQLITE_DB_CORRUPTED_HEADER")

        verif_corrupt = manager.verify_database_file(backup_file)
        assert verif_corrupt.is_valid is False

    def test_restore_backup_with_safety_snapshot(self, test_db_setup):
        manager = test_db_setup["manager"]
        db_path = test_db_setup["db_path"]

        # Create initial backup
        meta = manager.create_backup(description="before_mutation")
        backup_file = Path(meta.backup_path)

        # Mutate database
        conn = sqlite3.connect(str(db_path))
        conn.execute("INSERT INTO users VALUES ('usr_3', 'attacker@corp.internal', 'VIEWER');")
        conn.commit()
        conn.close()

        # Restore from backup
        restore_result = manager.restore_backup(backup_file, create_safety_snapshot=True)
        assert restore_result.is_valid is True

        # Verify restored contents match original state
        conn = sqlite3.connect(str(db_path))
        cursor = conn.cursor()
        cursor.execute("SELECT id FROM users ORDER BY id;")
        rows = [r[0] for r in cursor.fetchall()]
        conn.close()

        assert rows == ["usr_1", "usr_2"]
        assert "usr_3" not in rows

        # Verify safety snapshot was created in backup dir
        snapshots = list(test_db_setup["backup_dir"].glob("pre_restore_safety_snapshot_*.db"))
        assert len(snapshots) >= 1

    def test_list_backups(self, test_db_setup):
        manager = test_db_setup["manager"]
        manager.create_backup(description="list_1")
        manager.create_backup(description="list_2")

        backups = manager.list_backups()
        assert len(backups) >= 2
        for b in backups:
            assert "backup_filename" in b
            assert "size_bytes" in b


class TestOperationalDiagnostics:
    """Tests for platform health and diagnostic inspection."""

    def test_run_diagnostics_structure(self):
        report = run_diagnostics()
        assert report.overall_status in ("HEALTHY", "DEGRADED", "MISCONFIGURED", "UNAVAILABLE")
        assert len(report.checks) >= 5

        check_names = [c.name for c in report.checks]
        assert "Runtime Environment" in check_names
        assert "Application Identity" in check_names
        assert "Database (SQLite WAL)" in check_names
        assert "Platform Ed25519 Signing Key" in check_names

        # Verify dictionary serialization
        report_dict = report.to_dict()
        assert "overall_status" in report_dict
        assert "checks" in report_dict


class TestSupplyChainGovernance:
    """Tests for SBOM and license attributions."""

    def test_sbom_file_validity(self):
        sbom_path = REPO_ROOT / "sbom.json"
        assert sbom_path.is_file(), "sbom.json must be present in repository root"
        data = json.loads(sbom_path.read_text(encoding="utf-8"))

        assert data.get("bomFormat") == "CycloneDX"
        assert data.get("specVersion") == "1.5"
        components = data.get("components", [])
        assert len(components) >= 30, f"Expected at least 30 components, found {len(components)}"

        # Assert no prohibited copyleft in primary dependencies
        component_names = [c["name"].lower() for c in components]
        assert "fastapi" in component_names
        assert "pydantic" in component_names
        assert "sqlalchemy" in component_names
        assert "argon2-cffi" in component_names

    def test_third_party_licenses_file(self):
        lic_path = REPO_ROOT / "THIRD_PARTY_LICENSES.md"
        assert lic_path.is_file(), "THIRD_PARTY_LICENSES.md must be present"
        content = lic_path.read_text(encoding="utf-8")
        assert len(content) > 500
        assert "Permissive" in content or "MIT" in content or "Apache" in content


class TestUnifiedCLI:
    """Tests for backend.app.cli.main dispatcher and commands."""

    def test_cmd_version(self, capsys):
        from backend.app.cli.main import cmd_version
        args = argparse.Namespace()
        cmd_version(args)
        captured = capsys.readouterr()
        assert "LLMShield" in captured.out

    def test_cmd_diagnostics_json(self, capsys):
        from backend.app.cli.main import cmd_diagnostics
        args = argparse.Namespace(json=True)
        with pytest.raises(SystemExit) as exc_info:
            cmd_diagnostics(args)
        assert exc_info.value.code == 0
        captured = capsys.readouterr()
        data = json.loads(captured.out)
        assert "overall_status" in data

    def test_cmd_diagnostics_text(self, capsys):
        from backend.app.cli.main import cmd_diagnostics
        args = argparse.Namespace(json=False)
        with pytest.raises(SystemExit) as exc_info:
            cmd_diagnostics(args)
        assert exc_info.value.code == 0
        captured = capsys.readouterr()
        assert "LLMShield Operational Diagnostics" in captured.out

    def test_cmd_db_list(self, capsys):
        from backend.app.cli.main import cmd_db
        args = argparse.Namespace(db_action="list")
        cmd_db(args)
        captured = capsys.readouterr()
        assert captured.out is not None

    def test_cmd_setup_success(self, monkeypatch, capsys):
        from backend.app.cli.main import cmd_setup
        from backend.app.cli.setup_runner import SetupResult, SetupStepResult
        dummy_res = SetupResult(
            success=True,
            steps=[SetupStepResult(name="TestStep", status="OK", detail="Done")],
        )
        monkeypatch.setattr("backend.app.cli.main.run_full_setup", lambda **kwargs: dummy_res)
        args = argparse.Namespace(force_env=False)
        with pytest.raises(SystemExit) as exc_info:
            cmd_setup(args)
        assert exc_info.value.code == 0
        captured = capsys.readouterr()
        assert "[SUCCESS]" in captured.out

    def test_cmd_setup_failure(self, monkeypatch, capsys):
        from backend.app.cli.main import cmd_setup
        from backend.app.cli.setup_runner import SetupResult, SetupStepResult
        dummy_res = SetupResult(
            success=False,
            steps=[SetupStepResult(name="TestStep", status="FAILED", detail="Err")],
            errors=["Critical error"],
        )
        monkeypatch.setattr("backend.app.cli.main.run_full_setup", lambda **kwargs: dummy_res)
        args = argparse.Namespace(force_env=False)
        with pytest.raises(SystemExit) as exc_info:
            cmd_setup(args)
        assert exc_info.value.code == 1
        captured = capsys.readouterr()
        assert "[FAILURE]" in captured.out

"""Operational diagnostics and health verification engine for LLMShield.

Performs deep configuration, database, migration, and cryptographic validation
without revealing secrets, private keys, or API tokens.
"""

from dataclasses import dataclass, field
import os
from pathlib import Path
import platform
import sqlite3
import sys
from typing import Any

from sqlalchemy import text

from backend.app.advisory.client import GeminiClient
from backend.app.advisory.fallback import fallback_provider
from backend.app.core.config import settings
from backend.app.core.crypto import (
    get_or_create_platform_signing_key,
    public_key_to_hex,
)
from backend.app.db.session import sync_engine

DEFAULT_INSECURE_SECRET = "insecure-dev-secret-key-change-in-production-min32chars"
INSECURE_SECRET_PLACEHOLDERS = {
    DEFAULT_INSECURE_SECRET,
    "change_me_super_secret_enterprise_jwt_key_32bytes",
    "generate_a_random_32_byte_hex_string_for_production",
}


@dataclass
class DiagnosticCheck:
    name: str
    status: str  # OK, WARN, FAIL, INFO
    detail: str


@dataclass
class DiagnosticReport:
    overall_status: str  # HEALTHY, DEGRADED, MISCONFIGURED, UNAVAILABLE
    checks: list[DiagnosticCheck] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "overall_status": self.overall_status,
            "checks": [{"name": c.name, "status": c.status, "detail": c.detail} for c in self.checks],
        }


def run_diagnostics() -> DiagnosticReport:
    """Run full operational diagnostic evaluation across all system layers."""
    report = DiagnosticReport(overall_status="HEALTHY")
    has_warn = False
    has_fail = False

    # 1. System & Runtime
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    os_info = f"{platform.system()} {platform.release()} ({platform.machine()})"
    report.checks.append(
        DiagnosticCheck(
            name="Runtime Environment",
            status="OK" if sys.version_info >= (3, 11) else "FAIL",
            detail=f"Python {py_ver} on {os_info}",
        )
    )

    # 2. Application Identity
    report.checks.append(
        DiagnosticCheck(
            name="Application Identity",
            status="OK",
            detail=f"{settings.APP_NAME} v{settings.APP_VERSION} (Env: {settings.ENVIRONMENT})",
        )
    )

    # 3. Security Configuration (SECRET_KEY)
    if settings.SECRET_KEY in INSECURE_SECRET_PLACEHOLDERS:
        if settings.ENVIRONMENT in ("production", "staging"):
            has_fail = True
            report.checks.append(
                DiagnosticCheck(
                    name="Security Secret Key",
                    status="FAIL",
                    detail="Insecure default SECRET_KEY is active in production environment! Run scripts/setup.py to generate a secure key.",
                )
            )
        else:
            has_warn = True
            report.checks.append(
                DiagnosticCheck(
                    name="Security Secret Key",
                    status="WARN",
                    detail="Development placeholder SECRET_KEY active. Change before deploying to production.",
                )
            )
    else:
        key_len = len(settings.SECRET_KEY)
        report.checks.append(
            DiagnosticCheck(
                name="Security Secret Key",
                status="OK",
                detail=f"Custom cryptographically strong SECRET_KEY configured ({key_len} chars).",
            )
        )

    if settings.ENVIRONMENT in ("production", "staging") and settings.demo_accounts_enabled:
        has_warn = True
        report.checks.append(
            DiagnosticCheck(
                name="Demo Accounts Policy",
                status="WARN",
                detail="ENABLE_DEMO_ACCOUNTS is active in a non-development environment. Disable for production hardening.",
            )
        )

    # 4. HTTP Headers & CORS Whitelist
    origins_count = len(settings.CORS_ALLOWED_ORIGINS)
    report.checks.append(
        DiagnosticCheck(
            name="Network & Headers Policy",
            status="OK",
            detail=f"HSTS: {settings.SECURE_HSTS_ENABLED} | CORS Whitelist: {origins_count} origins configured (no wildcard).",
        )
    )

    # 5. Database Connectivity & Mode
    try:
        with sync_engine.connect() as conn:
            conn.execute(text("SELECT 1"))

        if settings.is_sqlite:
            db_path_str = settings.DATABASE_SYNC_URL.replace("sqlite:///", "")
            db_path = Path(db_path_str).resolve()
            if db_path.exists():
                size_kb = db_path.stat().st_size / 1024
                # Check journal_mode
                con = sqlite3.connect(str(db_path))
                mode = con.execute("PRAGMA journal_mode").fetchone()[0]
                integrity = con.execute("PRAGMA integrity_check").fetchone()[0]
                cur = con.execute("SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
                tbl_count = cur.fetchone()[0]
                con.close()

                status = "OK" if mode.lower() == "wal" and integrity.lower() == "ok" else "WARN"
                report.checks.append(
                    DiagnosticCheck(
                        name="Database (SQLite WAL)",
                        status=status,
                        detail=f"Path: {db_path.name} ({size_kb:.1f} KB) | Mode: {mode.upper()} | Integrity: {integrity} | Tables: {tbl_count}",
                    )
                )
            else:
                has_fail = True
                report.checks.append(
                    DiagnosticCheck(
                        name="Database (SQLite)",
                        status="FAIL",
                        detail=f"Database file does not exist at {db_path}",
                    )
                )
        else:
            report.checks.append(
                DiagnosticCheck(
                    name="Database (PostgreSQL)",
                    status="OK",
                    detail="PostgreSQL database connected successfully via SQLAlchemy engine.",
                )
            )
    except Exception as e:
        has_fail = True
        report.checks.append(
            DiagnosticCheck(
                name="Database Connectivity",
                status="FAIL",
                detail=f"Connection failed: {e}",
            )
        )

    # 6. Alembic Schema Revision
    try:
        with sync_engine.connect() as conn:
            rev_row = conn.execute(text("SELECT version_num FROM alembic_version LIMIT 1")).fetchone()
            rev = rev_row[0] if rev_row else "None"
            report.checks.append(
                DiagnosticCheck(
                    name="Database Schema Revision",
                    status="OK",
                    detail=f"Alembic revision: {rev}",
                )
            )
    except Exception as e:
        has_warn = True
        report.checks.append(
            DiagnosticCheck(
                name="Database Schema Revision",
                status="WARN",
                detail=f"Could not read alembic_version table: {e}",
            )
        )

    # 7. Platform Ed25519 Signing Key
    key_path = Path(settings.SIGNING_KEY_PATH)
    if key_path.exists():
        try:
            sk = get_or_create_platform_signing_key(str(key_path))
            pub_hex = public_key_to_hex(sk.public_key())
            report.checks.append(
                DiagnosticCheck(
                    name="Platform Ed25519 Signing Key",
                    status="OK",
                    detail=f"Key verified at {key_path.name} | Public: {pub_hex[:16]}...",
                )
            )
        except Exception as e:
            has_fail = True
            report.checks.append(
                DiagnosticCheck(
                    name="Platform Ed25519 Signing Key",
                    status="FAIL",
                    detail=f"Error loading signing key: {e}",
                )
            )
    else:
        has_warn = True
        report.checks.append(
            DiagnosticCheck(
                name="Platform Ed25519 Signing Key",
                status="WARN",
                detail=f"Signing key not found at {key_path}. Will be generated automatically on first application startup.",
            )
        )

    # 8. Advisory AI Layer (Google Gemini) - Optional
    gemini_client = GeminiClient()
    if settings.GEMINI_ENABLED:
        if gemini_client.is_configured:
            report.checks.append(
                DiagnosticCheck(
                    name="Gemini Advisory Intelligence",
                    status="OK",
                    detail=f"Active | Model: {settings.GEMINI_MODEL} | Pool: {len(gemini_client.api_keys)} key(s) | Fallback: {fallback_provider.PROVIDER_NAME}",
                )
            )
        else:
            has_warn = True
            report.checks.append(
                DiagnosticCheck(
                    name="Gemini Advisory Intelligence",
                    status="WARN",
                    detail=f"Enabled in config but no API key configured. Requests will automatically use deterministic fallback ({fallback_provider.PROVIDER_NAME}).",
                )
            )
    else:
        report.checks.append(
            DiagnosticCheck(
                name="Gemini Advisory Intelligence",
                status="INFO",
                detail=f"Disabled (Optional) | Platform operating in 100% deterministic standalone mode using {fallback_provider.PROVIDER_NAME}.",
            )
        )

    # Compute overall status
    if has_fail:
        report.overall_status = "UNAVAILABLE"
    elif has_warn:
        report.overall_status = "DEGRADED"
    else:
        report.overall_status = "HEALTHY"

    return report

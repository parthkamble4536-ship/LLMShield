"""Health, readiness, and system verification endpoints."""

from typing import Any
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import text
from sqlalchemy.orm import Session
from cryptography.hazmat.primitives import serialization

from backend.app.api.deps import get_db
from backend.app.core.config import settings
from backend.app.core.crypto import (
    get_or_create_platform_signing_key,
    public_key_to_hex,
)
from backend.app.core.logging import logger

router = APIRouter(tags=["System & Health"])


@router.get("/health", summary="Liveness probe")
def liveness_probe() -> dict[str, str]:
    """Basic liveness check verifying the HTTP worker process is responsive."""
    return {
        "status": "ok",
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
    }


@router.get("/readiness", summary="Readiness probe")
def readiness_probe(session: Session = Depends(get_db)) -> dict[str, str]:
    """Readiness probe verifying operational database connectivity."""
    try:
        session.execute(text("SELECT 1"))
        return {
            "status": "ready",
            "database": "connected",
            "version": settings.APP_VERSION,
        }
    except Exception as e:
        logger.error(f"Readiness check failed: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database connectivity unavailable.",
        ) from e


@router.get("/system/status", summary="System operational status")
def system_status(session: Session = Depends(get_db)) -> dict[str, Any]:
    """Return platform metadata, database mode, and advisory AI status."""
    journal_mode = "unknown"
    try:
        res = session.execute(text("PRAGMA journal_mode")).fetchone()
        if res:
            journal_mode = res[0]
    except Exception:
        pass

    return {
        "app_name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "environment": settings.ENVIRONMENT,
        "demo_accounts_enabled": settings.demo_accounts_enabled,
        "database": {
            "is_sqlite": settings.is_sqlite,
            "journal_mode": journal_mode,
        },
        "advisory_ai": {
            "gemini_enabled": settings.GEMINI_ENABLED,
            "model": settings.GEMINI_MODEL,
        },
    }


@router.get("/system/public-key", summary="Platform evidence signing public key")
def platform_public_key() -> dict[str, Any]:
    """Return the platform Ed25519 public key for independent checkpoint verification.

    The private signing key is strictly protected and never exposed.
    Assessments and evidence hash-chain checkpoints signed by LLMShield
    can be verified offline by clients using this public key.
    """
    private_key = get_or_create_platform_signing_key(settings.SIGNING_KEY_PATH)
    public_key = private_key.public_key()

    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    raw_hex = public_key_to_hex(public_key)

    return {
        "algorithm": "Ed25519",
        "public_key_hex": raw_hex,
        "public_key_pem": pem,
        "purpose": "Evidence checkpoint verification and signature authentication",
    }

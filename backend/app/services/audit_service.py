"""Audit logging service recording security-sensitive events in immutable audit_logs table."""

from typing import Any
from sqlalchemy.orm import Session
from backend.app.db.models.assessment import AuditLog
from backend.app.core.logging import logger


def record_audit_log(
    session: Session,
    org_id: str,
    action: str,
    resource_type: str,
    user_id: str | None = None,
    resource_id: str | None = None,
    ip_address: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Record an audit log entry atomically."""
    audit = AuditLog(
        org_id=org_id,
        user_id=user_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        ip_address=ip_address,
        details=details or {},
    )
    session.add(audit)
    session.flush()

    logger.info(
        f"AUDIT: {action} on {resource_type}:{resource_id or 'none'}",
        extra={
            "org_id": org_id,
            "user_id": user_id,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
        },
    )
    return audit


def list_audit_logs(
    session: Session,
    org_id: str,
    limit: int = 100,
    offset: int = 0,
) -> list[AuditLog]:
    """Retrieve audit logs strictly scoped to the tenant organization."""
    return (
        session.query(AuditLog)
        .filter_by(org_id=org_id)
        .order_by(AuditLog.timestamp.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )


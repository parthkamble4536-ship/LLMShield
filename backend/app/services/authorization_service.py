"""Target authorization grant service managing verification, replay defense, and revocation."""

from datetime import datetime, timezone, timedelta
from typing import Any
from sqlalchemy.orm import Session
from backend.app.db.models.target import Target, TargetAuthorization
from backend.app.db.models.tenant import User
from backend.app.core.exceptions import (
    LLMShieldError,
    ReplayAttackDetectedError,
    AuthorizationExpiredError,
)
from backend.app.services.audit_service import record_audit_log


def create_authorization_grant(
    session: Session,
    org_id: str,
    target_id: str,
    user: User,
    authorization_type: str,
    authorization_nonce: str,
    permitted_scopes: dict[str, Any],
    valid_days: int = 30,
) -> TargetAuthorization:
    """Issue a formal authorization grant with cryptographic replay protection."""
    # Ensure target belongs to org
    target = session.query(Target).filter_by(org_id=org_id, id=target_id).first()
    if not target:
        raise LLMShieldError(f"Target '{target_id}' not found in organization.")

    # Replay protection: check if authorization_nonce was ever used anywhere
    existing_nonce = session.query(TargetAuthorization).filter_by(
        authorization_nonce=authorization_nonce
    ).first()
    if existing_nonce:
        raise ReplayAttackDetectedError(
            f"Authorization nonce '{authorization_nonce}' has already been consumed."
        )

    now = datetime.now(timezone.utc)
    # Hard cap at 30 days maximum validity
    days = min(valid_days, 30)
    expires_at = now + timedelta(days=days)

    grant = TargetAuthorization(
        target_id=target.id,
        authorizer_user_id=user.id,
        authorization_type=authorization_type,
        authorization_nonce=authorization_nonce,
        permitted_scopes_json=permitted_scopes,
        status="ACTIVE",
        issued_at=now,
        expires_at=expires_at,
    )
    session.add(grant)
    session.flush()

    record_audit_log(
        session=session,
        org_id=org_id,
        user_id=user.id,
        action="AUTHORIZATION_GRANT_ISSUED",
        resource_type="target_authorization",
        resource_id=grant.id,
        details={
            "target_id": target.id,
            "type": authorization_type,
            "valid_until": expires_at.isoformat(),
        },
    )
    return grant


def validate_target_authorization(
    session: Session,
    org_id: str,
    target_id: str,
) -> TargetAuthorization:
    """Validate that target currently holds an active, non-expired authorization grant.

    Raises:
        AuthorizationExpiredError: If all grants are expired.
        LLMShieldError: If no active authorization grant exists.
    """
    now = datetime.now(timezone.utc)
    grant = session.query(TargetAuthorization).join(Target).filter(
        Target.org_id == org_id,
        TargetAuthorization.target_id == target_id,
        TargetAuthorization.status == "ACTIVE",
    ).order_by(TargetAuthorization.expires_at.desc()).first()

    def _to_utc(dt: datetime) -> datetime:
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)

    if not grant:
        # Check if there is an expired grant
        expired = session.query(TargetAuthorization).join(Target).filter(
            Target.org_id == org_id,
            TargetAuthorization.target_id == target_id,
        ).order_by(TargetAuthorization.expires_at.desc()).first()
        if expired and _to_utc(expired.expires_at) <= now:
            raise AuthorizationExpiredError("Target authorization has expired.")
        raise LLMShieldError("No active authorization grant found for target.")

    if _to_utc(grant.expires_at) <= now:
        grant.status = "EXPIRED"
        session.flush()
        raise AuthorizationExpiredError("Target authorization has expired.")

    return grant


def revoke_authorization_grant(
    session: Session,
    org_id: str,
    target_id: str,
    user: User,
    reason: str = "Administrative revocation",
) -> int:
    """Revoke all active authorization grants for a target immediately."""
    now = datetime.now(timezone.utc)
    grants = session.query(TargetAuthorization).join(Target).filter(
        Target.org_id == org_id,
        TargetAuthorization.target_id == target_id,
        TargetAuthorization.status == "ACTIVE",
    ).all()

    if not grants:
        raise LLMShieldError(f"No active authorization grants to revoke for target '{target_id}'.")

    revoked_count = 0
    for grant in grants:
        grant.status = "REVOKED"
        grant.revoked_at = now
        grant.revocation_reason = reason
        revoked_count += 1

    session.flush()
    record_audit_log(
        session=session,
        org_id=org_id,
        user_id=user.id,
        action="AUTHORIZATION_REVOKED",
        resource_type="target",
        resource_id=target_id,
        details={"revoked_grants_count": revoked_count, "reason": reason},
    )
    return revoked_count


def list_target_authorizations(session: Session, org_id: str, target_id: str) -> list[TargetAuthorization]:
    """List all authorization grants issued for a target, enforcing tenant isolation."""
    target = session.query(Target).filter_by(org_id=org_id, id=target_id).first()
    if not target:
        raise LLMShieldError(f"Target '{target_id}' not found in organization.")
    return (
        session.query(TargetAuthorization)
        .filter_by(target_id=target.id)
        .order_by(TargetAuthorization.issued_at.desc())
        .all()
    )

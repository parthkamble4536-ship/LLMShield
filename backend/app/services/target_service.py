"""Target management service enforcing tenant isolation and encrypted credentials."""

from sqlalchemy.orm import Session
from backend.app.db.models.target import Target
from backend.app.db.models.tenant import User
from backend.app.core.security import (
    decrypt_target_credential,
    encrypt_target_credential,
    is_legacy_credential_ciphertext,
)
from backend.app.core.exceptions import LLMShieldError, TargetNotFoundError
from backend.app.services.audit_service import record_audit_log


def create_target(
    session: Session,
    org_id: str,
    user: User,
    name: str,
    target_type: str,
    network_boundary: str,
    endpoint_url: str,
    auth_token: str | None = None,
    max_rpm: int = 60,
    timeout_seconds: int = 15,
) -> Target:
    """Register an AI application target with encrypted credentials at rest."""
    existing = session.query(Target).filter_by(org_id=org_id, name=name).first()
    if existing:
        raise LLMShieldError(f"Target '{name}' already exists in this organization.", extra={"field": "name"})

    encrypted_token = encrypt_target_credential(auth_token) if auth_token else None

    target = Target(
        org_id=org_id,
        name=name,
        target_type=target_type,
        network_boundary=network_boundary,
        endpoint_url=endpoint_url,
        encrypted_auth_token=encrypted_token,
        max_rpm=max_rpm,
        timeout_seconds=timeout_seconds,
        created_by=user.id,
    )
    session.add(target)
    session.flush()

    record_audit_log(
        session=session,
        org_id=org_id,
        user_id=user.id,
        action="TARGET_REGISTERED",
        resource_type="target",
        resource_id=target.id,
        details={"name": name, "target_type": target_type, "boundary": network_boundary},
    )
    return target


def list_targets(session: Session, org_id: str) -> list[Target]:
    """List targets strictly isolated to the specified tenant organization."""
    return session.query(Target).filter_by(org_id=org_id).order_by(Target.created_at.desc()).all()


def get_target(session: Session, org_id: str, target_id: str) -> Target:
    """Retrieve target by ID, asserting tenant isolation."""
    target = session.query(Target).filter_by(org_id=org_id, id=target_id).first()
    if not target:
        raise TargetNotFoundError(f"Target '{target_id}' not found in organization.")
    return target


def update_target(
    session: Session,
    org_id: str,
    user: User,
    target_id: str,
    name: str | None = None,
    endpoint_url: str | None = None,
    auth_token: str | None = None,
    max_rpm: int | None = None,
    timeout_seconds: int | None = None,
) -> Target:
    """Update target properties."""
    target = get_target(session, org_id, target_id)
    if name and name != target.name:
        dup = session.query(Target).filter(
            Target.org_id == org_id,
            Target.name == name,
            Target.id != target_id,
        ).first()
        if dup:
            raise LLMShieldError(f"Target '{name}' already exists in this organization.", extra={"field": "name"})
        target.name = name
    if endpoint_url:
        target.endpoint_url = endpoint_url
    if auth_token is not None:
        target.encrypted_auth_token = encrypt_target_credential(auth_token)
    if max_rpm:
        target.max_rpm = max_rpm
    if timeout_seconds:
        target.timeout_seconds = timeout_seconds

    session.flush()
    record_audit_log(
        session=session,
        org_id=org_id,
        user_id=user.id,
        action="TARGET_UPDATED",
        resource_type="target",
        resource_id=target.id,
    )
    return target


def delete_target(session: Session, org_id: str, user: User, target_id: str) -> None:
    """Delete target and cascade delete owned authorizations/assessments."""
    target = get_target(session, org_id, target_id)
    session.delete(target)
    session.flush()

    record_audit_log(
        session=session,
        org_id=org_id,
        user_id=user.id,
        action="TARGET_DELETED",
        resource_type="target",
        resource_id=target_id,
    )


def migrate_stored_target_credentials(session: Session) -> dict[str, int]:
    """Migrate legacy Fernet-encrypted target credentials to AES-256-GCM at rest."""
    targets = (
        session.query(Target)
        .filter(Target.encrypted_auth_token.isnot(None), Target.encrypted_auth_token != "")
        .all()
    )
    migrated = 0
    already_aes256 = 0
    for target in targets:
        token = target.encrypted_auth_token
        if is_legacy_credential_ciphertext(token):
            plaintext = decrypt_target_credential(token)
            target.encrypted_auth_token = encrypt_target_credential(plaintext)
            migrated += 1
        else:
            already_aes256 += 1

    if migrated > 0:
        session.flush()
    return {
        "total": len(targets),
        "migrated": migrated,
        "already_aes256_gcm": already_aes256,
    }

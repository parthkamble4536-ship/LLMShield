"""Organization and RBAC membership management service."""

from sqlalchemy.orm import Session
from backend.app.db.models.tenant import (
    Organization,
    User,
    Role,
    Permission,
    RolePermission,
    OrganizationMembership,
)
from backend.app.core.exceptions import LLMShieldError
from backend.app.services.audit_service import record_audit_log


SYSTEM_ROLES = {
    "ORG_ADMIN": [
        "org:manage", "user:invite", "target:create", "target:read", "target:update",
        "target:delete", "target:authorize", "target:revoke", "assessment:run",
        "assessment:read", "report:export", "audit:read",
    ],
    "SECURITY_LEAD": [
        "target:create", "target:read", "target:update", "target:authorize",
        "target:revoke", "assessment:run", "assessment:read", "report:export", "audit:read",
    ],
    "OPERATOR": [
        "target:read", "assessment:run", "assessment:read", "report:export",
    ],
    "AUDITOR": [
        "target:read", "assessment:read", "report:export", "audit:read",
    ],
    "VIEWER": [
        "target:read", "assessment:read", "report:export",
    ],
}


def seed_system_roles_and_permissions(session: Session) -> None:
    """Idempotently seed default system roles and permissions."""
    # Seed all unique permissions
    perm_cache = {}
    for perm_list in SYSTEM_ROLES.values():
        for code in perm_list:
            if code not in perm_cache:
                p = session.query(Permission).filter_by(code=code).first()
                if not p:
                    p = Permission(code=code, name=code.replace(":", " ").title())
                    session.add(p)
                    session.flush()
                perm_cache[code] = p

    # Seed roles and link permissions
    for role_name, codes in SYSTEM_ROLES.items():
        role = session.query(Role).filter_by(name=role_name).first()
        if not role:
            role = Role(name=role_name, description=f"System {role_name} role", is_system=True)
            session.add(role)
            session.flush()

            for code in codes:
                rp = RolePermission(role_id=role.id, permission_id=perm_cache[code].id)
                session.add(rp)
            session.flush()


def seed_default_users_and_organization(session: Session) -> None:
    """Idempotently seed system roles, default organization, and optional demo accounts."""
    from backend.app.core.config import settings
    from backend.app.core.logging import logger
    from backend.app.core.security import hash_password

    # 1. Ensure system roles exist
    seed_system_roles_and_permissions(session)

    # 2. Seed Default Organization
    default_org = session.query(Organization).filter_by(slug="default-org").first()
    if not default_org:
        default_org = Organization(name="Default Organization", slug="default-org", is_active=True)
        session.add(default_org)
        session.flush()

    if not settings.demo_accounts_enabled:
        logger.info("Skipping demo RBAC account seeding in non-development environment.")
        return

    # 3. Pre-configured RBAC demo accounts for dev/test or explicit demo opt-in
    seed_accounts = [
        {
            "username": "admin",
            "email": "admin@llmshield.ai",
            "password": "AdminPass123!",
            "role": "ORG_ADMIN",
        },
        {
            "username": "lead",
            "email": "lead@llmshield.ai",
            "password": "LeadPass123!",
            "role": "SECURITY_LEAD",
        },
        {
            "username": "auditor",
            "email": "auditor@llmshield.ai",
            "password": "AuditorPass123!",
            "role": "AUDITOR",
        },
    ]

    for acc in seed_accounts:
        user = session.query(User).filter_by(email=acc["email"]).first()
        if not user:
            user = User(
                username=acc["username"],
                email=acc["email"],
                password_hash=hash_password(acc["password"]),
                is_active=True,
            )
            session.add(user)
            session.flush()

        role = session.query(Role).filter_by(name=acc["role"]).first()
        if role and default_org:
            membership = (
                session.query(OrganizationMembership)
                .filter_by(org_id=default_org.id, user_id=user.id)
                .first()
            )
            if not membership:
                membership = OrganizationMembership(
                    org_id=default_org.id,
                    user_id=user.id,
                    role_id=role.id,
                )
                session.add(membership)
                session.flush()


def seed_target_authorizations(session: Session) -> None:
    """Idempotently issue ACTIVE authorization grants for legacy targets with zero grant history.

    Targets that already have an authorization record (including REVOKED or EXPIRED)
    must preserve their explicit governance state across server restarts.
    """
    import secrets
    from datetime import datetime, timezone, timedelta
    from backend.app.db.models.target import Target, TargetAuthorization

    targets = session.query(Target).all()
    seeded = 0
    for target in targets:
        existing_grant = (
            session.query(TargetAuthorization)
            .filter_by(target_id=target.id)
            .first()
        )
        if not existing_grant:
            now = datetime.now(timezone.utc)
            grant = TargetAuthorization(
                target_id=target.id,
                authorizer_user_id=None,  # system-seeded at startup
                authorization_type="INTERNAL_ADMIN_OVERRIDE",
                authorization_nonce=f"startup-seed-{secrets.token_hex(12)}",
                permitted_scopes_json={"permitted_categories": ["ALL"]},
                status="ACTIVE",
                issued_at=now,
                expires_at=now + timedelta(days=365),
            )
            session.add(grant)
            session.flush()
            seeded += 1
    if seeded:
        from backend.app.core.logging import logger
        logger.info(f"Seeded {seeded} missing authorization grant(s) for existing targets.")


def create_organization(session: Session, name: str, slug: str, creator: User) -> Organization:
    """Create a new tenant organization and assign the creator as ORG_ADMIN."""
    existing = session.query(Organization).filter_by(slug=slug).first()
    if existing:
        raise LLMShieldError(f"Organization slug '{slug}' already exists.", extra={"field": "slug"})

    # Ensure system roles are seeded
    seed_system_roles_and_permissions(session)

    org = Organization(name=name, slug=slug, is_active=True)
    session.add(org)
    session.flush()

    # Assign creator as ORG_ADMIN
    admin_role = session.query(Role).filter_by(name="ORG_ADMIN").first()
    if not admin_role:
        raise LLMShieldError("ORG_ADMIN role missing in system.")

    membership = OrganizationMembership(
        org_id=org.id,
        user_id=creator.id,
        role_id=admin_role.id,
    )
    session.add(membership)
    session.flush()

    record_audit_log(
        session=session,
        org_id=org.id,
        user_id=creator.id,
        action="ORGANIZATION_CREATED",
        resource_type="organization",
        resource_id=org.id,
        details={"name": name, "slug": slug},
    )
    return org


def update_organization(
    session: Session,
    org_id: str,
    acting_user: User,
    name: str | None = None,
    slug: str | None = None,
) -> Organization:
    """Update organization name and/or slug with uniqueness enforcement."""
    org = session.query(Organization).filter_by(id=org_id).first()
    if not org:
        raise LLMShieldError(f"Organization '{org_id}' not found.")

    if slug is not None and slug != org.slug:
        conflict = session.query(Organization).filter(
            Organization.slug == slug,
            Organization.id != org_id,
        ).first()
        if conflict:
            raise LLMShieldError(f"Organization slug '{slug}' already exists.", extra={"field": "slug"})
        org.slug = slug

    if name is not None:
        org.name = name

    session.flush()
    record_audit_log(
        session=session,
        org_id=org.id,
        user_id=acting_user.id,
        action="ORGANIZATION_UPDATED",
        resource_type="organization",
        resource_id=org.id,
        details={"name": org.name, "slug": org.slug},
    )
    return org


def add_organization_member(
    session: Session,
    org_id: str,
    target_user_id: str,
    role_name: str,
    acting_user: User,
) -> OrganizationMembership:
    """Add or update an organization member's role assignment."""
    user = session.query(User).filter_by(id=target_user_id).first()
    if not user:
        raise LLMShieldError(f"User with ID '{target_user_id}' not found.")

    role = session.query(Role).filter_by(name=role_name).first()
    if not role:
        raise LLMShieldError(f"Role '{role_name}' does not exist.")

    membership = session.query(OrganizationMembership).filter_by(
        org_id=org_id, user_id=target_user_id
    ).first()

    if membership:
        membership.role_id = role.id
    else:
        membership = OrganizationMembership(
            org_id=org_id,
            user_id=target_user_id,
            role_id=role.id,
        )
        session.add(membership)

    session.flush()
    record_audit_log(
        session=session,
        org_id=org_id,
        user_id=acting_user.id,
        action="MEMBERSHIP_ASSIGNED",
        resource_type="organization_membership",
        resource_id=membership.id,
        details={"user_id": target_user_id, "role": role_name},
    )
    return membership

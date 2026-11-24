"""FastAPI dependencies for authentication, tenant isolation, and RBAC permission checks."""

from collections.abc import Generator
from typing import Annotated
from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session
from backend.app.db.session import SyncSessionLocal
from backend.app.db.models.tenant import User, OrganizationMembership, RolePermission, Permission
from backend.app.core.security import decode_access_token
from backend.app.core.exceptions import LLMShieldError

security_scheme = HTTPBearer(auto_error=False)


def get_db() -> Generator[Session, None, None]:
    """Provide a database session."""
    session = SyncSessionLocal()
    try:
        yield session
    finally:
        session.close()


def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(security_scheme)],
    session: Annotated[Session, Depends(get_db)],
) -> User:
    """Validate Bearer JWT access token and return the authenticated User."""
    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or malformed Authorization header.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        payload = decode_access_token(credentials.credentials)
    except LLMShieldError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=e.detail,
            headers={"WWW-Authenticate": "Bearer"},
        ) from e

    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token claims.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = session.query(User).filter_by(id=user_id, is_active=True).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def get_current_org_membership(
    user: Annotated[User, Depends(get_current_user)],
    session: Annotated[Session, Depends(get_db)],
    x_organization_id: Annotated[str | None, Header(alias="X-Organization-ID")] = None,
) -> OrganizationMembership:
    """Enforce tenant isolation by verifying the user's active membership in the target organization."""
    if not x_organization_id:
        # Fall back to user's first organization membership if not provided in header
        membership = session.query(OrganizationMembership).filter_by(user_id=user.id).first()
        if not membership:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="User does not belong to any organization. Create an organization first.",
            )
        return membership

    membership = session.query(OrganizationMembership).filter_by(
        org_id=x_organization_id, user_id=user.id
    ).first()

    if not membership:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: user is not a member of the requested organization.",
        )
    return membership


class RequirePermission:
    """RBAC Permission dependency enforcing fine-grained privileges."""

    def __init__(self, permission_code: str) -> None:
        self.permission_code = permission_code

    def __call__(
        self,
        membership: Annotated[OrganizationMembership, Depends(get_current_org_membership)],
        session: Annotated[Session, Depends(get_db)],
    ) -> OrganizationMembership:
        # Check if the role assigned to this membership has the required permission
        has_perm = session.query(RolePermission).join(Permission).filter(
            RolePermission.role_id == membership.role_id,
            Permission.code == self.permission_code,
        ).first()

        if not has_perm:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission denied: missing required privilege '{self.permission_code}'.",
            )
        return membership

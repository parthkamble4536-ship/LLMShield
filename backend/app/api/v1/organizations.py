"""Organization and tenancy management API endpoints."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.app.api.deps import (
    RequirePermission,
    get_current_org_membership,
    get_current_user,
    get_db,
)
from backend.app.db.models.tenant import Organization, OrganizationMembership, Role, User
from backend.app.schemas.organization import (
    MembershipCreateRequest,
    MembershipResponse,
    OrganizationCreateRequest,
    OrganizationResponse,
    OrganizationUpdateRequest,
)
from backend.app.services.organization_service import (
    add_organization_member,
    create_organization,
    update_organization,
)

router = APIRouter(prefix="/organizations", tags=["Organizations & Tenancy"])


@router.post(
    "/",
    response_model=OrganizationResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new organization",
)
def create_org(
    payload: OrganizationCreateRequest,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db),
) -> OrganizationResponse:
    """Create a new tenant organization and assign the creator as ORG_ADMIN."""
    org = create_organization(
        session=session,
        name=payload.name,
        slug=payload.slug,
        creator=current_user,
    )
    session.commit()
    return OrganizationResponse.model_validate(org)


@router.get(
    "/",
    response_model=list[OrganizationResponse],
    summary="List organizations the current user belongs to",
)
def list_user_organizations(
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db),
) -> list[OrganizationResponse]:
    """Retrieve all organizations where the current user holds an active membership."""
    memberships = (
        session.query(OrganizationMembership)
        .filter_by(user_id=current_user.id)
        .all()
    )
    org_ids = [m.org_id for m in memberships]
    orgs = session.query(Organization).filter(Organization.id.in_(org_ids)).all()
    return [OrganizationResponse.model_validate(o) for o in orgs]


@router.post(
    "/{org_id}/members",
    response_model=MembershipResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Add or update an organization member",
)
def add_member(
    org_id: str,
    payload: MembershipCreateRequest,
    membership: OrganizationMembership = Depends(RequirePermission("user:invite")),
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db),
) -> MembershipResponse:
    """Assign a role to a user within the organization. Requires 'user:invite' permission."""
    if membership.org_id != org_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot manage members of an organization you are not actively scoped to.",
        )

    new_member = add_organization_member(
        session=session,
        org_id=org_id,
        target_user_id=payload.user_id,
        role_name=payload.role_name,
        acting_user=current_user,
    )
    session.commit()
    return MembershipResponse.model_validate(new_member)


@router.get(
    "/{org_id}",
    response_model=OrganizationResponse,
    summary="Get organization details",
)
def get_organization_details(
    org_id: str,
    membership: OrganizationMembership = Depends(get_current_org_membership),
    session: Session = Depends(get_db),
) -> OrganizationResponse:
    """Retrieve details for the active organization asserting membership."""
    if membership.org_id != org_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot view details of an organization you are not actively scoped to.",
        )
    org = session.query(Organization).filter_by(id=org_id).first()
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found.")
    return OrganizationResponse.model_validate(org)


@router.patch(
    "/{org_id}",
    response_model=OrganizationResponse,
    summary="Update organization name or slug",
)
def patch_organization(
    org_id: str,
    payload: OrganizationUpdateRequest,
    membership: OrganizationMembership = Depends(RequirePermission("org:manage")),
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db),
) -> OrganizationResponse:
    """Update organization details. Requires 'org:manage' permission."""
    if membership.org_id != org_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot modify an organization you are not actively scoped to.",
        )
    org = update_organization(
        session=session,
        org_id=org_id,
        acting_user=current_user,
        name=payload.name,
        slug=payload.slug,
    )
    session.commit()
    return OrganizationResponse.model_validate(org)


@router.get(
    "/{org_id}/members",
    response_model=list[MembershipResponse],
    summary="List members of an organization",
)
def list_members(
    org_id: str,
    membership: OrganizationMembership = Depends(get_current_org_membership),
    session: Session = Depends(get_db),
) -> list[MembershipResponse]:
    """List all members belonging to the specified organization."""
    if membership.org_id != org_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot view members of an organization you are not actively scoped to.",
        )

    members = session.query(OrganizationMembership).filter_by(org_id=org_id).all()
    out: list[MembershipResponse] = []
    for m in members:
        item = MembershipResponse.model_validate(m)
        if m.user:
            item.username = m.user.username
            item.email = m.user.email
        out.append(item)
    return out

"""Target management and cryptographic authorization grant API endpoints."""

from typing import Any
from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.orm import Session

from backend.app.api.deps import (
    RequirePermission,
    get_current_org_membership,
    get_current_user,
    get_db,
)
from backend.app.db.models.tenant import OrganizationMembership, User
from backend.app.schemas.target import (
    TargetAuthorizationCreateRequest,
    TargetAuthorizationResponse,
    TargetCreateRequest,
    TargetResponse,
    TargetUpdateRequest,
)
from backend.app.schemas.assessment import ConnectionValidationResponse
from backend.app.adapters.simulated_adapter import SimulatedTargetAdapter
from backend.app.adapters.openai_adapter import OpenAICompatibleAdapter
from backend.app.core.security import decrypt_target_credential
from backend.app.core.exceptions import LLMShieldError
from backend.app.services.authorization_service import (
    create_authorization_grant,
    list_target_authorizations,
    revoke_authorization_grant,
    validate_target_authorization,
)
from backend.app.services.target_service import (
    create_target,
    delete_target,
    get_target,
    list_targets,
    update_target,
)

router = APIRouter(prefix="/targets", tags=["Targets & Authorization"])


@router.post(
    "/",
    response_model=TargetResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new target AI application",
)
def register_target(
    payload: TargetCreateRequest,
    membership: OrganizationMembership = Depends(RequirePermission("target:create")),
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db),
) -> TargetResponse:
    """Register an AI application target with encrypted credentials at rest."""
    target = create_target(
        session=session,
        org_id=membership.org_id,
        user=current_user,
        name=payload.name,
        target_type=payload.target_type,
        network_boundary=payload.network_boundary,
        endpoint_url=payload.endpoint_url,
        auth_token=payload.auth_token,
        max_rpm=payload.max_rpm,
        timeout_seconds=payload.timeout_seconds,
    )
    session.commit()
    return TargetResponse.model_validate(target)


@router.get(
    "/",
    response_model=list[TargetResponse],
    summary="List targets for current tenant organization",
)
def get_all_targets(
    membership: OrganizationMembership = Depends(RequirePermission("target:read")),
    session: Session = Depends(get_db),
) -> list[TargetResponse]:
    """Retrieve all targets scoped strictly to the current tenant organization."""
    targets = list_targets(session=session, org_id=membership.org_id)
    return [TargetResponse.model_validate(t) for t in targets]


@router.get(
    "/{target_id}",
    response_model=TargetResponse,
    summary="Retrieve target details",
)
def get_single_target(
    target_id: str,
    membership: OrganizationMembership = Depends(RequirePermission("target:read")),
    session: Session = Depends(get_db),
) -> TargetResponse:
    """Get target details by ID, enforcing tenant boundary isolation."""
    target = get_target(session=session, org_id=membership.org_id, target_id=target_id)
    return TargetResponse.model_validate(target)


@router.put(
    "/{target_id}",
    response_model=TargetResponse,
    summary="Update target settings",
)
def modify_target(
    target_id: str,
    payload: TargetUpdateRequest,
    membership: OrganizationMembership = Depends(RequirePermission("target:update")),
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db),
) -> TargetResponse:
    """Update target properties such as rate limit, endpoint URL, or authentication token."""
    target = update_target(
        session=session,
        org_id=membership.org_id,
        user=current_user,
        target_id=target_id,
        name=payload.name,
        endpoint_url=payload.endpoint_url,
        auth_token=payload.auth_token,
        max_rpm=payload.max_rpm,
        timeout_seconds=payload.timeout_seconds,
    )
    session.commit()
    return TargetResponse.model_validate(target)


@router.delete(
    "/{target_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a target",
)
def remove_target(
    target_id: str,
    membership: OrganizationMembership = Depends(RequirePermission("target:delete")),
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db),
) -> Response:
    """Delete target and cascade delete owned authorizations and assessments."""
    delete_target(
        session=session,
        org_id=membership.org_id,
        user=current_user,
        target_id=target_id,
    )
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# --- Authorization Grants ---


@router.post(
    "/{target_id}/authorizations",
    response_model=TargetAuthorizationResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Issue a formal target authorization grant",
)
def issue_authorization(
    target_id: str,
    payload: TargetAuthorizationCreateRequest,
    membership: OrganizationMembership = Depends(RequirePermission("target:authorize")),
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db),
) -> TargetAuthorizationResponse:
    """Issue a formal authorization grant with cryptographic nonce replay protection."""
    grant = create_authorization_grant(
        session=session,
        org_id=membership.org_id,
        target_id=target_id,
        user=current_user,
        authorization_type=payload.authorization_type,
        authorization_nonce=payload.authorization_nonce,
        permitted_scopes=payload.permitted_scopes,
        valid_days=payload.valid_days,
    )
    session.commit()
    return TargetAuthorizationResponse.model_validate(grant)


@router.get(
    "/{target_id}/authorizations",
    response_model=list[TargetAuthorizationResponse],
    summary="List authorization grants for a target",
)
def get_authorizations(
    target_id: str,
    membership: OrganizationMembership = Depends(RequirePermission("target:read")),
    session: Session = Depends(get_db),
) -> list[TargetAuthorizationResponse]:
    """List all authorization grants issued for a target."""
    grants = list_target_authorizations(
        session=session,
        org_id=membership.org_id,
        target_id=target_id,
    )
    return [TargetAuthorizationResponse.model_validate(g) for g in grants]


@router.post(
    "/{target_id}/authorizations/verify",
    summary="Verify active authorization status for testing",
)
def verify_authorization(
    target_id: str,
    membership: OrganizationMembership = Depends(RequirePermission("target:read")),
    session: Session = Depends(get_db),
) -> dict[str, Any]:
    """Verify whether a target currently holds an active, non-expired authorization grant."""
    grant = validate_target_authorization(
        session=session,
        org_id=membership.org_id,
        target_id=target_id,
    )
    return {
        "authorized": True,
        "target_id": target_id,
        "grant_id": grant.id,
        "authorization_type": grant.authorization_type,
        "status": grant.status,
        "expires_at": grant.expires_at.isoformat(),
        "permitted_scopes": grant.permitted_scopes_json,
    }


@router.post(
    "/{target_id}/revoke",
    summary="Revoke all active authorization grants for a target",
)
def revoke_authorization(
    target_id: str,
    reason: str = "Administrative revocation",
    membership: OrganizationMembership = Depends(RequirePermission("target:revoke")),
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db),
) -> dict[str, Any]:
    """Instantly revoke all active authorization grants for a target."""
    revoked_count = revoke_authorization_grant(
        session=session,
        org_id=membership.org_id,
        target_id=target_id,
        user=current_user,
        reason=reason,
    )
    session.commit()
    return {
        "status": "revoked",
        "target_id": target_id,
        "revoked_grants_count": revoked_count,
        "reason": reason,
    }


@router.post(
    "/{target_id}/validate-connection",
    response_model=ConnectionValidationResponse,
    summary="Validate connection and SSRF policy for a target",
)
async def validate_target_connection(
    target_id: str,
    membership: OrganizationMembership = Depends(RequirePermission("target:read")),
    session: Session = Depends(get_db),
) -> ConnectionValidationResponse:
    """Perform pre-flight connectivity, authentication, and SSRF validation against target."""
    target = get_target(session=session, org_id=membership.org_id, target_id=target_id)

    if target.target_type == "SIMULATED":
        adapter = SimulatedTargetAdapter()
    elif target.target_type == "OPENAI_COMPATIBLE":
        auth_token = decrypt_target_credential(target.encrypted_auth_token) if target.encrypted_auth_token else None
        adapter = OpenAICompatibleAdapter(
            endpoint_url=target.endpoint_url,
            auth_token=auth_token,
            network_boundary=target.network_boundary,
            timeout_seconds=target.timeout_seconds,
        )
    else:
        raise LLMShieldError(f"Unsupported target adapter type '{target.target_type}'.")

    result = await adapter.validate_connection()
    return ConnectionValidationResponse(
        success=result.success,
        latency_ms=result.latency_ms,
        message=result.message,
        error_code=result.error_code,
        target_info=result.target_info,
    )


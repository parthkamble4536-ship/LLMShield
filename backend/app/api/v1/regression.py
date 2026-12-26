"""Security regression testing endpoints for managing cases, campaigns, and outcomes."""

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from backend.app.api.deps import RequirePermission, get_current_user, get_db
from backend.app.core.exceptions import ResourceNotFoundError
from backend.app.db.models.regression import RegressionCampaign, RegressionCase, RegressionResult
from backend.app.db.models.tenant import OrganizationMembership, User
from backend.app.regression.service import RegressionService
from backend.app.schemas.regression import (
    RegressionCampaignCreateRequest,
    RegressionCampaignResponse,
    RegressionCampaignRunRequest,
    RegressionCaseCreateRequest,
    RegressionCaseResponse,
    RegressionResultResponse,
)

router = APIRouter(prefix="/regression", tags=["Security Regression Testing"])


@router.post(
    "/cases",
    response_model=RegressionCaseResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Promote a vulnerability finding into a permanent regression case",
)
def create_regression_case(
    payload: RegressionCaseCreateRequest,
    membership: OrganizationMembership = Depends(RequirePermission("assessment:run")),
    session: Session = Depends(get_db),
) -> RegressionCaseResponse:
    """Create reusable regression case from historical finding."""
    service = RegressionService(session=session)
    case = service.create_case_from_finding(
        org_id=membership.org_id,
        finding_id=payload.finding_id,
        title=payload.title,
        expected_outcome=payload.expected_outcome,
    )
    return RegressionCaseResponse.model_validate(case)


@router.get(
    "/cases",
    response_model=list[RegressionCaseResponse],
    summary="List regression cases for organization",
)
def list_regression_cases(
    membership: OrganizationMembership = Depends(RequirePermission("assessment:read")),
    session: Session = Depends(get_db),
) -> list[RegressionCaseResponse]:
    """Retrieve active regression cases for current tenant."""
    cases = (
        session.query(RegressionCase)
        .filter_by(org_id=membership.org_id, status="ACTIVE")
        .order_by(RegressionCase.created_at.desc())
        .all()
    )
    return [RegressionCaseResponse.model_validate(c) for c in cases]


@router.get(
    "/campaigns",
    response_model=list[RegressionCampaignResponse],
    summary="List regression campaigns for organization",
)
def list_regression_campaigns(
    membership: OrganizationMembership = Depends(RequirePermission("assessment:read")),
    session: Session = Depends(get_db),
) -> list[RegressionCampaignResponse]:
    """Retrieve regression campaigns strictly scoped to current tenant."""
    campaigns = (
        session.query(RegressionCampaign)
        .filter_by(org_id=membership.org_id)
        .order_by(RegressionCampaign.created_at.desc())
        .limit(50)
        .all()
    )
    return [RegressionCampaignResponse.model_validate(c) for c in campaigns]


@router.post(
    "/campaigns",
    response_model=RegressionCampaignResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new regression campaign",
)
def create_regression_campaign(
    payload: RegressionCampaignCreateRequest,
    membership: OrganizationMembership = Depends(RequirePermission("assessment:run")),
    session: Session = Depends(get_db),
) -> RegressionCampaignResponse:
    """Initialize regression campaign against an authorized target."""
    service = RegressionService(session=session)
    campaign = service.create_campaign(
        org_id=membership.org_id,
        target_id=payload.target_id,
        name=payload.name,
        description=payload.description,
    )
    return RegressionCampaignResponse.model_validate(campaign)


@router.get(
    "/campaigns/{campaign_id}",
    response_model=RegressionCampaignResponse,
    summary="Get regression campaign status and results",
)
def get_regression_campaign(
    campaign_id: str,
    membership: OrganizationMembership = Depends(RequirePermission("assessment:read")),
    session: Session = Depends(get_db),
) -> RegressionCampaignResponse:
    """Retrieve regression campaign details and individual case results."""
    campaign = (
        session.query(RegressionCampaign)
        .filter_by(id=campaign_id, org_id=membership.org_id)
        .first()
    )
    if not campaign:
        raise ResourceNotFoundError(f"Regression campaign '{campaign_id}' not found.")

    results = session.query(RegressionResult).filter_by(campaign_id=campaign_id).all()
    resp = RegressionCampaignResponse.model_validate(campaign)
    resp.results = [RegressionResultResponse.model_validate(r) for r in results]
    return resp


@router.post(
    "/campaigns/{campaign_id}/run",
    response_model=RegressionCampaignResponse,
    summary="Execute regression campaign against target",
)
async def run_regression_campaign(
    campaign_id: str,
    payload: RegressionCampaignRunRequest = RegressionCampaignRunRequest(),
    membership: OrganizationMembership = Depends(RequirePermission("assessment:run")),
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db),
) -> RegressionCampaignResponse:
    """Execute regression campaign verifying authorization and evaluating outcomes."""
    service = RegressionService(session=session)
    completed_campaign = await service.execute_campaign(
        org_id=membership.org_id,
        campaign_id=campaign_id,
        regression_case_ids=payload.regression_case_ids,
        user=current_user,
        execution_config=payload.execution_config,
    )
    results = session.query(RegressionResult).filter_by(campaign_id=campaign_id).all()
    resp = RegressionCampaignResponse.model_validate(completed_campaign)
    resp.results = [RegressionResultResponse.model_validate(r) for r in results]
    return resp

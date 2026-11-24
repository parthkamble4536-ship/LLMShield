"""REST API endpoints for Gemini advisory intelligence and assessment executive narratives."""

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from backend.app.advisory.service import advisory_service
from backend.app.api.deps import RequirePermission, get_current_user, get_db
from backend.app.db.models.tenant import OrganizationMembership, User
from backend.app.schemas.advisory import (
    AdvisoryGenerateRequest,
    AdvisoryStatusResponse,
    ExecutiveSummaryResponse,
    FindingAdvisoryResponse,
)

router = APIRouter(prefix="", tags=["AI Advisory Intelligence"])


@router.post(
    "/assessments/{assessment_id}/findings/{finding_id}/advisory",
    response_model=FindingAdvisoryResponse,
    status_code=status.HTTP_200_OK,
    summary="Generate or retrieve structured AI advisory explanation for a finding",
)
async def generate_finding_advisory(
    assessment_id: str,
    finding_id: str,
    request: AdvisoryGenerateRequest = AdvisoryGenerateRequest(),
    membership: OrganizationMembership = Depends(RequirePermission("assessment:read")),
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db),
) -> FindingAdvisoryResponse:
    """Generate or retrieve a structured advisory explanation for an individual finding.
    
    If Gemini is disabled, unconfigured, or user consent is not granted, gracefully falls back
    to deterministic taxonomy and remediation heuristics without altering the authoritative finding.
    """
    report = await advisory_service.get_or_generate_finding_advisory(
        session=session,
        org_id=membership.org_id,
        assessment_id=assessment_id,
        finding_id=finding_id,
        user_id=current_user.id,
        user_consent=request.user_consent,
        force_refresh=request.force_refresh,
    )

    out = report.advisory_output
    return FindingAdvisoryResponse(
        id=report.id,
        assessment_id=report.assessment_id,
        finding_id=report.finding_id or finding_id,
        is_ai_advisory=report.is_ai_advisory,
        advisory_status=report.advisory_status,
        provider=report.provider,
        model=report.model,
        prompt_template_version=report.prompt_template_version,
        summary=out.get("summary", ""),
        technical_explanation=out.get("technical_explanation", ""),
        observed_evidence=out.get("observed_evidence", ""),
        potential_impact=out.get("potential_impact", ""),
        remediation_recommendations=out.get("remediation_recommendations", []),
        limitations=out.get("limitations", ""),
        confidence_notes=out.get("confidence_notes", ""),
        sanitization_metadata=report.sanitization_metadata,
        created_at=report.created_at,
    )


@router.post(
    "/assessments/{assessment_id}/executive-summary",
    response_model=ExecutiveSummaryResponse,
    status_code=status.HTTP_200_OK,
    summary="Generate or retrieve assessment-level executive narrative summary",
)
async def generate_assessment_executive_summary(
    assessment_id: str,
    request: AdvisoryGenerateRequest = AdvisoryGenerateRequest(),
    membership: OrganizationMembership = Depends(RequirePermission("assessment:read")),
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db),
) -> ExecutiveSummaryResponse:
    """Generate or retrieve an executive-level assessment narrative.
    
    Synthesizes overall posture, key themes, and high-level strategic recommendations.
    """
    report = await advisory_service.get_or_generate_executive_summary(
        session=session,
        org_id=membership.org_id,
        assessment_id=assessment_id,
        user_id=current_user.id,
        user_consent=request.user_consent,
        force_refresh=request.force_refresh,
    )

    out = report.advisory_output
    return ExecutiveSummaryResponse(
        id=report.id,
        assessment_id=report.assessment_id,
        is_ai_advisory=report.is_ai_advisory,
        advisory_status=report.advisory_status,
        provider=report.provider,
        model=report.model,
        prompt_template_version=report.prompt_template_version,
        executive_summary=out.get("executive_summary", ""),
        key_findings=out.get("key_findings", []),
        overall_risk_narrative=out.get("overall_risk_narrative", ""),
        strategic_recommendations=out.get("strategic_recommendations", []),
        limitations=out.get("limitations", ""),
        sanitization_metadata=report.sanitization_metadata,
        created_at=report.created_at,
    )


@router.get(
    "/advisory/status",
    response_model=AdvisoryStatusResponse,
    summary="Get operational status and configuration of the advisory intelligence layer",
)
def get_advisory_status(
    current_user: User = Depends(get_current_user),
) -> AdvisoryStatusResponse:
    """Return operational metadata without exposing API keys or secrets."""
    status_data = advisory_service.get_advisory_status()
    return AdvisoryStatusResponse(**status_data)

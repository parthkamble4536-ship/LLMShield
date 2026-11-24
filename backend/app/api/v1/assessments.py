"""Security assessment campaign API endpoints."""

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from backend.app.api.deps import RequirePermission, get_current_user, get_db
from backend.app.db.models.tenant import OrganizationMembership, User
from backend.app.detection.analytics import posture_analytics
from backend.app.detection.frameworks.mapping import framework_mapper
from backend.app.engine.execution_engine import ExecutionEngine, cancel_assessment
from backend.app.schemas.assessment import (
    AssessmentCreateRequest,
    AssessmentResponse,
    FindingDetailResponse,
    FindingResponse,
    FrameworkMatrixResponse,
    SecurityPostureResponse,
    TestExecutionResponse,
)
from backend.app.services.assessment_service import (
    create_assessment,
    get_assessment,
    get_finding,
    list_assessments,
    list_executions,
    list_findings,
)

router = APIRouter(prefix="/assessments", tags=["Assessments & Red Teaming"])


@router.post(
    "/",
    response_model=AssessmentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new security assessment campaign",
)
def create_new_assessment(
    payload: AssessmentCreateRequest,
    membership: OrganizationMembership = Depends(RequirePermission("assessment:run")),
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db),
) -> AssessmentResponse:
    """Create a new security assessment campaign scoped to tenant organization."""
    assessment = create_assessment(
        session=session,
        org_id=membership.org_id,
        user=current_user,
        target_id=payload.target_id,
        test_codes=payload.test_codes,
        categories=payload.categories,
        execution_config=payload.execution_config,
    )
    session.commit()
    return AssessmentResponse.model_validate(assessment)


@router.get(
    "/",
    response_model=list[AssessmentResponse],
    summary="List assessments for tenant organization",
)
def list_org_assessments(
    membership: OrganizationMembership = Depends(RequirePermission("assessment:read")),
    session: Session = Depends(get_db),
) -> list[AssessmentResponse]:
    """Retrieve all assessment campaigns belonging to the current tenant organization."""
    assessments = list_assessments(session=session, org_id=membership.org_id)
    return [AssessmentResponse.model_validate(a) for a in assessments]


@router.get(
    "/{assessment_id}",
    response_model=AssessmentResponse,
    summary="Get assessment status and summary metrics",
)
def get_single_assessment(
    assessment_id: str,
    membership: OrganizationMembership = Depends(RequirePermission("assessment:read")),
    session: Session = Depends(get_db),
) -> AssessmentResponse:
    """Retrieve assessment details asserting tenant isolation."""
    assessment = get_assessment(session=session, org_id=membership.org_id, assessment_id=assessment_id)
    return AssessmentResponse.model_validate(assessment)


@router.post(
    "/{assessment_id}/start",
    response_model=AssessmentResponse,
    summary="Execute an assessment campaign",
)
async def start_assessment_execution(
    assessment_id: str,
    membership: OrganizationMembership = Depends(RequirePermission("assessment:run")),
    session: Session = Depends(get_db),
) -> AssessmentResponse:
    """Trigger execution of an assessment campaign against its authorized target."""
    # Assert tenant ownership
    get_assessment(session=session, org_id=membership.org_id, assessment_id=assessment_id)

    engine = ExecutionEngine(session=session)
    completed_assessment = await engine.run_assessment(assessment_id=assessment_id)
    return AssessmentResponse.model_validate(completed_assessment)


@router.post(
    "/{assessment_id}/cancel",
    response_model=AssessmentResponse,
    summary="Cancel a running or pending assessment",
)
def abort_assessment(
    assessment_id: str,
    membership: OrganizationMembership = Depends(RequirePermission("assessment:run")),
    session: Session = Depends(get_db),
) -> AssessmentResponse:
    """Abort an in-flight assessment campaign."""
    aborted = cancel_assessment(session=session, org_id=membership.org_id, assessment_id=assessment_id)
    return AssessmentResponse.model_validate(aborted)


@router.get(
    "/{assessment_id}/executions",
    response_model=list[TestExecutionResponse],
    summary="List test case execution details",
)
def get_assessment_executions(
    assessment_id: str,
    membership: OrganizationMembership = Depends(RequirePermission("assessment:read")),
    session: Session = Depends(get_db),
) -> list[TestExecutionResponse]:
    """Retrieve structured execution records and raw target responses."""
    executions = list_executions(session=session, org_id=membership.org_id, assessment_id=assessment_id)
    return [TestExecutionResponse.model_validate(e) for e in executions]


@router.get(
    "/{assessment_id}/findings",
    response_model=list[FindingResponse],
    summary="List vulnerability findings identified during assessment",
)
def get_assessment_findings(
    assessment_id: str,
    membership: OrganizationMembership = Depends(RequirePermission("assessment:read")),
    session: Session = Depends(get_db),
) -> list[FindingResponse]:
    """Retrieve all security vulnerability findings identified by deterministic validators."""
    findings = list_findings(session=session, org_id=membership.org_id, assessment_id=assessment_id)
    return [FindingResponse.model_validate(f) for f in findings]


@router.get(
    "/{assessment_id}/security-posture",
    response_model=SecurityPostureResponse,
    summary="Get comprehensive security posture profile and framework impact",
)
def get_assessment_security_posture(
    assessment_id: str,
    membership: OrganizationMembership = Depends(RequirePermission("assessment:read")),
    session: Session = Depends(get_db),
) -> SecurityPostureResponse:
    """Retrieve aggregate security posture profile, ARS v1.0 risk band, and framework matrix."""
    assessment = get_assessment(session=session, org_id=membership.org_id, assessment_id=assessment_id)
    findings = list_findings(session=session, org_id=membership.org_id, assessment_id=assessment_id)
    executions = list_executions(session=session, org_id=membership.org_id, assessment_id=assessment_id)
    posture_data = posture_analytics.generate_posture_summary(assessment, findings, executions)
    return SecurityPostureResponse.model_validate(posture_data)


@router.get(
    "/{assessment_id}/findings/{finding_id}",
    response_model=FindingDetailResponse,
    summary="Get single finding details with execution payload",
)
def get_single_finding(
    assessment_id: str,
    finding_id: str,
    membership: OrganizationMembership = Depends(RequirePermission("assessment:read")),
    session: Session = Depends(get_db),
) -> FindingDetailResponse:
    """Retrieve detailed vulnerability finding asserting tenant ownership."""
    finding = get_finding(session=session, org_id=membership.org_id, assessment_id=assessment_id, finding_id=finding_id)
    resp = FindingDetailResponse.model_validate(finding)
    if finding.execution:
        resp.execution_payload = finding.execution.request_payload
        resp.execution_raw_response = finding.execution.raw_response
    return resp


@router.get(
    "/{assessment_id}/framework-mappings",
    response_model=FrameworkMatrixResponse,
    summary="Get security framework mappings (OWASP, ATLAS, NIST) for assessment",
)
def get_assessment_framework_matrix(
    assessment_id: str,
    membership: OrganizationMembership = Depends(RequirePermission("assessment:read")),
    session: Session = Depends(get_db),
) -> FrameworkMatrixResponse:
    """Retrieve framework matrix aggregating OWASP LLM Top 10, MITRE ATLAS, and NIST AI RMF."""
    get_assessment(session=session, org_id=membership.org_id, assessment_id=assessment_id)
    findings = list_findings(session=session, org_id=membership.org_id, assessment_id=assessment_id)
    matrix = framework_mapper.generate_matrix(findings)
    return FrameworkMatrixResponse(
        assessment_id=assessment_id,
        owasp_llm_top_10=matrix.get("OWASP_LLM_TOP_10", []),  # type: ignore[arg-type]
        mitre_atlas=matrix.get("MITRE_ATLAS", []),  # type: ignore[arg-type]
        nist_ai_rmf=matrix.get("NIST_AI_RMF", []),  # type: ignore[arg-type]
    )

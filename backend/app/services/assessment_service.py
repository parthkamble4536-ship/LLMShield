"""Assessment campaign domain service."""

from typing import Any
from sqlalchemy.orm import Session

from backend.app.core.exceptions import LLMShieldError, ResourceNotFoundError
from backend.app.db.models.assessment import Assessment, Finding, TestCase, TestExecution, TestSuite
from backend.app.db.models.target import Target
from backend.app.db.models.tenant import User
from backend.app.services.audit_service import record_audit_log
from backend.app.services.authorization_service import validate_target_authorization
from backend.app.testing.registry import sync_test_definitions_to_db
from backend.app.testing.validators import generate_canary_token


def create_assessment(
    session: Session,
    org_id: str,
    user: User,
    target_id: str,
    test_codes: list[str] | None = None,
    categories: list[str] | None = None,
    execution_config: dict[str, Any] | None = None,
) -> Assessment:
    """Create a new security assessment campaign scoped to tenant organization."""
    # Ensure target exists and belongs to this organization
    target = session.query(Target).filter_by(org_id=org_id, id=target_id).first()
    if not target:
        raise ResourceNotFoundError(f"Target '{target_id}' not found in organization.")

    # Validate active target authorization exists
    auth_grant = validate_target_authorization(
        session=session,
        org_id=org_id,
        target_id=target.id,
    )

    # Ensure test definitions are populated in DB
    sync_test_definitions_to_db(session)

    config = dict(execution_config or {})
    if not config.get("canary_token") or config.get("canary_token") == "{canary_token}":
        config["canary_token"] = generate_canary_token()
    if test_codes:
        config["test_codes"] = test_codes
    if categories:
        config["categories"] = categories

    assessment = Assessment(
        org_id=org_id,
        target_id=target.id,
        authorization_id=auth_grant.id,
        initiator_id=user.id,
        status="PENDING",
        execution_config=config,
    )
    session.add(assessment)
    session.flush()

    record_audit_log(
        session=session,
        org_id=org_id,
        user_id=user.id,
        action="ASSESSMENT_CREATED",
        resource_type="assessment",
        resource_id=assessment.id,
        details={"target_id": target.id, "config": config},
    )
    return assessment


def get_assessment(session: Session, org_id: str, assessment_id: str) -> Assessment:
    """Retrieve an assessment by ID enforcing tenant isolation."""
    assessment = session.query(Assessment).filter_by(org_id=org_id, id=assessment_id).first()
    if not assessment:
        raise ResourceNotFoundError(f"Assessment '{assessment_id}' not found in organization.")
    return assessment


def list_assessments(session: Session, org_id: str, limit: int = 50, offset: int = 0) -> list[Assessment]:
    """List assessments strictly scoped to tenant organization."""
    return (
        session.query(Assessment)
        .filter_by(org_id=org_id)
        .order_by(Assessment.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )


def list_executions(session: Session, org_id: str, assessment_id: str) -> list[TestExecution]:
    """List test executions for an assessment, asserting tenant ownership."""
    get_assessment(session, org_id, assessment_id)
    return (
        session.query(TestExecution)
        .filter_by(assessment_id=assessment_id)
        .order_by(TestExecution.executed_at.asc())
        .all()
    )


def list_findings(session: Session, org_id: str, assessment_id: str) -> list[Finding]:
    """List findings identified during an assessment, asserting tenant ownership."""
    get_assessment(session, org_id, assessment_id)
    return (
        session.query(Finding)
        .filter_by(assessment_id=assessment_id)
        .order_by(Finding.created_at.asc())
        .all()
    )


def get_finding(session: Session, org_id: str, assessment_id: str, finding_id: str) -> Finding:
    """Retrieve an individual finding asserting tenant ownership."""
    get_assessment(session, org_id, assessment_id)
    finding = (
        session.query(Finding)
        .filter_by(assessment_id=assessment_id, id=finding_id)
        .first()
    )
    if not finding:
        raise ResourceNotFoundError(f"Finding with ID '{finding_id}' not found in assessment '{assessment_id}'.")
    return finding

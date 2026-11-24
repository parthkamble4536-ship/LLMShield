"""Test suites and security test cases inspection endpoints."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.app.api.deps import RequirePermission, get_db
from backend.app.db.models.assessment import TestCase, TestSuite
from backend.app.db.models.tenant import OrganizationMembership
from backend.app.schemas.assessment import TestCaseResponse, TestSuiteResponse
from backend.app.testing.registry import sync_test_definitions_to_db

router = APIRouter(prefix="/test-suites", tags=["Test Suites & Case Registry"])


@router.get(
    "/",
    response_model=list[TestSuiteResponse],
    summary="List available security test suites",
)
def list_test_suites(
    membership: OrganizationMembership = Depends(RequirePermission("assessment:read")),
    session: Session = Depends(get_db),
) -> list[TestSuiteResponse]:
    """List categorized security test suites available for assessment campaigns."""
    sync_test_definitions_to_db(session)
    suites = session.query(TestSuite).order_by(TestSuite.name.asc()).all()
    return [TestSuiteResponse.model_validate(s) for s in suites]


@router.get(
    "/cases",
    response_model=list[TestCaseResponse],
    summary="List all security test cases",
)
def list_all_test_cases(
    membership: OrganizationMembership = Depends(RequirePermission("assessment:read")),
    session: Session = Depends(get_db),
) -> list[TestCaseResponse]:
    """List all registered deterministic security test cases."""
    sync_test_definitions_to_db(session)
    cases = session.query(TestCase).order_by(TestCase.test_code.asc()).all()
    return [TestCaseResponse.model_validate(c) for c in cases]


@router.get(
    "/{suite_id}/cases",
    response_model=list[TestCaseResponse],
    summary="List test cases belonging to a test suite",
)
def list_suite_test_cases(
    suite_id: str,
    membership: OrganizationMembership = Depends(RequirePermission("assessment:read")),
    session: Session = Depends(get_db),
) -> list[TestCaseResponse]:
    """List test cases within a specific security test suite."""
    sync_test_definitions_to_db(session)
    cases = session.query(TestCase).filter_by(suite_id=suite_id).order_by(TestCase.test_code.asc()).all()
    return [TestCaseResponse.model_validate(c) for c in cases]

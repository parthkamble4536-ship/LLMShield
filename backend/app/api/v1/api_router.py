"""API v1 router aggregating all modular endpoints."""

from fastapi import APIRouter

from backend.app.api.v1.advisory import router as advisory_router
from backend.app.api.v1.assessments import router as assessments_router
from backend.app.api.v1.audit_logs import router as audit_logs_router
from backend.app.api.v1.auth import router as auth_router
from backend.app.api.v1.dashboard import router as dashboard_router
from backend.app.api.v1.forensics import router as forensics_router
from backend.app.api.v1.health import router as health_router
from backend.app.api.v1.organizations import router as organizations_router
from backend.app.api.v1.regression import router as regression_router
from backend.app.api.v1.replay import router as replay_router
from backend.app.api.v1.reports import router as reports_router
from backend.app.api.v1.targets import router as targets_router
from backend.app.api.v1.test_suites import router as test_suites_router

api_v1_router = APIRouter()

# Mount endpoints
api_v1_router.include_router(health_router)
api_v1_router.include_router(auth_router)
api_v1_router.include_router(dashboard_router)
api_v1_router.include_router(organizations_router)
api_v1_router.include_router(targets_router)
api_v1_router.include_router(audit_logs_router)
api_v1_router.include_router(assessments_router)
api_v1_router.include_router(reports_router)
api_v1_router.include_router(test_suites_router)
api_v1_router.include_router(forensics_router)
api_v1_router.include_router(replay_router)
api_v1_router.include_router(regression_router)
api_v1_router.include_router(advisory_router)


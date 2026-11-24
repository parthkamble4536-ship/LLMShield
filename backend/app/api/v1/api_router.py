"""API v1 router aggregating all modular endpoints."""

from fastapi import APIRouter

from backend.app.api.v1.audit_logs import router as audit_logs_router
from backend.app.api.v1.auth import router as auth_router
from backend.app.api.v1.health import router as health_router
from backend.app.api.v1.organizations import router as organizations_router
from backend.app.api.v1.targets import router as targets_router

api_v1_router = APIRouter()

# Mount endpoints
api_v1_router.include_router(health_router)
api_v1_router.include_router(auth_router)
api_v1_router.include_router(organizations_router)
api_v1_router.include_router(targets_router)
api_v1_router.include_router(audit_logs_router)

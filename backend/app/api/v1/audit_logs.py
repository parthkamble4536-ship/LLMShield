"""Audit log inspection API endpoints."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from backend.app.api.deps import RequirePermission, get_db
from backend.app.db.models.tenant import OrganizationMembership
from backend.app.schemas.audit import AuditLogResponse
from backend.app.services.audit_service import list_audit_logs

router = APIRouter(prefix="/audit-logs", tags=["Audit Logs"])


@router.get(
    "/",
    response_model=list[AuditLogResponse],
    summary="List tenant audit logs",
)
def get_tenant_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    membership: OrganizationMembership = Depends(RequirePermission("audit:read")),
    session: Session = Depends(get_db),
) -> list[AuditLogResponse]:
    """Retrieve immutable audit logs strictly scoped to the tenant organization."""
    logs = list_audit_logs(
        session=session,
        org_id=membership.org_id,
        limit=limit,
        offset=offset,
    )
    return [AuditLogResponse.model_validate(log) for log in logs]

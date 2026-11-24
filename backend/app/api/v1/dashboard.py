"""Dashboard summary intelligence API aggregating system, target, assessment, and risk posture metrics."""

from typing import Any
from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from backend.app.api.deps import RequirePermission, get_db
from backend.app.core.config import settings
from backend.app.db.models.assessment import Assessment, Finding
from backend.app.db.models.target import Target
from backend.app.db.models.tenant import OrganizationMembership
from backend.app.reporting.service import _determine_posture

router = APIRouter(prefix="/dashboard", tags=["Dashboard Intelligence"])


@router.get(
    "/summary",
    summary="Get tenant executive dashboard metrics and posture distribution",
    status_code=status.HTTP_200_OK,
)
def get_dashboard_summary(
    membership: OrganizationMembership = Depends(RequirePermission("assessment:read")),
    session: Session = Depends(get_db),
) -> dict[str, Any]:
    """Retrieve high-level posture KPIs, severity distribution, and recent activity for the current organization."""
    org_id = membership.org_id

    # Targets count
    target_count = session.query(Target).filter_by(org_id=org_id).count()

    # Assessments counts
    assessments = session.query(Assessment).filter_by(org_id=org_id).all()
    assessment_count = len(assessments)
    running_count = sum(1 for a in assessments if a.status == "RUNNING")
    completed_count = sum(1 for a in assessments if a.status == "COMPLETED")
    failed_count = sum(1 for a in assessments if a.status in ("FAILED", "ERROR"))

    # Posture distribution & Average ARS
    completed_assessments = [a for a in assessments if a.status == "COMPLETED"]
    avg_ars = (
        round(sum(a.risk_score for a in completed_assessments) / len(completed_assessments), 1)
        if completed_assessments
        else 0.0
    )

    posture_counts = {"CRITICAL": 0, "POOR": 0, "FAIR": 0, "GOOD": 0, "EXCELLENT": 0}
    for a in completed_assessments:
        tier = _determine_posture(a.risk_score)
        posture_counts[tier] = posture_counts.get(tier, 0) + 1

    # Findings metrics
    assessment_ids = [a.id for a in assessments]
    raw_findings = (
        session.query(Finding)
        .filter(Finding.assessment_id.in_(assessment_ids))
        .all()
        if assessment_ids
        else []
    )

    finding_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in raw_findings:
        sev = f.severity.upper()
        if sev in finding_counts:
            finding_counts[sev] += 1
        else:
            finding_counts["INFO"] += 1

    # Recent 5 assessments
    recent_assessments_query = (
        session.query(Assessment)
        .filter_by(org_id=org_id)
        .order_by(Assessment.created_at.desc())
        .limit(5)
        .all()
    )
    recent_assessments = [
        {
            "id": a.id,
            "target_id": a.target_id,
            "target_name": a.target.name if a.target else "Unknown",
            "status": a.status,
            "total_tests": a.total_tests,
            "passed_tests": a.passed_tests,
            "failed_tests": a.failed_tests,
            "risk_score": round(a.risk_score, 1),
            "created_at": a.created_at.isoformat() if a.created_at else None,
        }
        for a in recent_assessments_query
    ]

    # Recent 5 findings
    recent_findings_query = (
        session.query(Finding)
        .filter(Finding.assessment_id.in_(assessment_ids))
        .order_by(Finding.created_at.desc())
        .limit(5)
        .all()
        if assessment_ids
        else []
    )
    recent_findings = [
        {
            "id": f.id,
            "assessment_id": f.assessment_id,
            "title": f.title,
            "category": f.category,
            "severity": f.severity,
            "confidence": f.confidence,
            "created_at": f.created_at.isoformat() if f.created_at else None,
        }
        for f in recent_findings_query
    ]

    # System Status summary
    system_status = {
        "app_name": settings.APP_NAME,
        "app_version": settings.APP_VERSION,
        "gemini_enabled": settings.GEMINI_ENABLED,
        "gemini_model": settings.GEMINI_MODEL,
        "credentials_configured": bool(settings.GEMINI_API_KEY or getattr(settings, "gemini_api_keys_list", [])),
    }

    return {
        "target_count": target_count,
        "assessment_count": assessment_count,
        "running_assessments": running_count,
        "completed_assessments": completed_count,
        "failed_assessments": failed_count,
        "total_findings": len(raw_findings),
        "finding_counts": finding_counts,
        "average_ars": avg_ars,
        "overall_posture": _determine_posture(avg_ars),
        "posture_distribution": posture_counts,
        "recent_assessments": recent_assessments,
        "recent_findings": recent_findings,
        "system_status": system_status,
    }

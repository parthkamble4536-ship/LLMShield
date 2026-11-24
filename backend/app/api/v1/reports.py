"""Security assessment multi-format reporting endpoints (HTML, PDF, JSON, CSV)."""

from typing import Any
from fastapi import APIRouter, Depends, Query, Response, status
from fastapi.responses import HTMLResponse
from sqlalchemy.orm import Session

from backend.app.api.deps import RequirePermission, get_db
from backend.app.db.models.tenant import OrganizationMembership
from backend.app.reporting.renderers import render_csv, render_html, render_json, render_pdf
from backend.app.reporting.service import reporting_service

router = APIRouter(prefix="/assessments/{assessment_id}/report", tags=["Reports & Exports"])


@router.get(
    "/data",
    summary="Get canonical assessment report data model",
    status_code=status.HTTP_200_OK,
)
def get_report_data(
    assessment_id: str,
    membership: OrganizationMembership = Depends(RequirePermission("report:export")),
    session: Session = Depends(get_db),
) -> dict[str, Any]:
    """Retrieve full canonical JSON data model for assessment report."""
    report = reporting_service.compile_report_data(
        session=session,
        assessment_id=assessment_id,
        org_id=membership.org_id,
    )
    return report.to_dict()


@router.get(
    "/html",
    summary="View or download self-contained HTML assessment report",
    response_class=HTMLResponse,
    status_code=status.HTTP_200_OK,
)
def get_report_html(
    assessment_id: str,
    download: bool = Query(False, description="If true, set attachment header for file download."),
    membership: OrganizationMembership = Depends(RequirePermission("report:export")),
    session: Session = Depends(get_db),
) -> HTMLResponse:
    """Render self-contained HTML report with embedded styles, scripts, and dark cyber theme."""
    report = reporting_service.compile_report_data(
        session=session,
        assessment_id=assessment_id,
        org_id=membership.org_id,
    )
    content = render_html(report, standalone=True)
    headers = {}
    if download:
        headers["Content-Disposition"] = f'attachment; filename="llmshield-report-{assessment_id}.html"'
    return HTMLResponse(content=content, headers=headers)


@router.get(
    "/pdf",
    summary="Download corporate light-themed PDF assessment report",
    status_code=status.HTTP_200_OK,
)
def get_report_pdf(
    assessment_id: str,
    membership: OrganizationMembership = Depends(RequirePermission("report:export")),
    session: Session = Depends(get_db),
) -> Response:
    """Generate and return light-themed corporate PDF report using ReportLab Platypus."""
    report = reporting_service.compile_report_data(
        session=session,
        assessment_id=assessment_id,
        org_id=membership.org_id,
    )
    pdf_bytes = render_pdf(report)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="llmshield-report-{assessment_id}.pdf"',
            "Content-Length": str(len(pdf_bytes)),
        },
    )


@router.get(
    "/json",
    summary="Download canonical JSON assessment report",
    status_code=status.HTTP_200_OK,
)
def get_report_json(
    assessment_id: str,
    download: bool = Query(False, description="If true, set attachment header for file download."),
    membership: OrganizationMembership = Depends(RequirePermission("report:export")),
    session: Session = Depends(get_db),
) -> Response:
    """Export assessment report as canonical JSON formatted string."""
    report = reporting_service.compile_report_data(
        session=session,
        assessment_id=assessment_id,
        org_id=membership.org_id,
    )
    json_str = render_json(report)
    headers = {"Content-Type": "application/json"}
    if download:
        headers["Content-Disposition"] = f'attachment; filename="llmshield-report-{assessment_id}.json"'
    return Response(content=json_str, media_type="application/json", headers=headers)


@router.get(
    "/csv",
    summary="Download formula-safe CSV findings list",
    status_code=status.HTTP_200_OK,
)
def get_report_csv(
    assessment_id: str,
    membership: OrganizationMembership = Depends(RequirePermission("report:export")),
    session: Session = Depends(get_db),
) -> Response:
    """Export assessment findings as a sanitized CSV file protected against formula injection."""
    report = reporting_service.compile_report_data(
        session=session,
        assessment_id=assessment_id,
        org_id=membership.org_id,
    )
    csv_str = render_csv(report)
    return Response(
        content=csv_str,
        media_type="text/csv",
        headers={
            "Content-Disposition": f'attachment; filename="llmshield-findings-{assessment_id}.csv"',
            "Content-Type": "text/csv; charset=utf-8",
        },
    )

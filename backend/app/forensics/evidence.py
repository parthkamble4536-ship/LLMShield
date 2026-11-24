"""Forensic evidence management: retrieval, provenance, and audit logging."""

from datetime import datetime, timezone
from typing import Any
from sqlalchemy.orm import Session

from backend.app.core.exceptions import ResourceNotFoundError
from backend.app.core.logging import logger
from backend.app.db.models.assessment import Assessment, Finding, ForensicTrace, TestExecution
from backend.app.db.models.tenant import User
from backend.app.services.assessment_service import get_assessment
from backend.app.services.audit_service import record_audit_log


class EvidenceManager:
    """Manages secure access to forensic traces and finding-associated raw evidence."""

    def get_assessment_traces(
        self,
        session: Session,
        org_id: str,
        assessment_id: str,
        user: User | None = None,
        offset: int = 0,
        limit: int = 100,
    ) -> list[ForensicTrace]:
        """Retrieve paginated forensic event ledger records asserting tenant isolation."""
        assessment = get_assessment(session=session, org_id=org_id, assessment_id=assessment_id)

        traces = (
            session.query(ForensicTrace)
            .filter_by(assessment_id=assessment.id)
            .order_by(ForensicTrace.sequence_index.asc())
            .offset(offset)
            .limit(limit)
            .all()
        )

        if user:
            record_audit_log(
                session=session,
                org_id=org_id,
                user_id=user.id,
                action="FORENSIC_TRACES_ACCESSED",
                resource_type="forensic_trace",
                resource_id=assessment_id,
                details={"offset": offset, "limit": limit, "count": len(traces)},
            )
            session.commit()

        return traces

    def get_finding_evidence(
        self,
        session: Session,
        org_id: str,
        finding_id: str,
        user: User | None = None,
    ) -> dict[str, Any]:
        """Retrieve complete provenance and raw evidence for a vulnerability finding."""
        finding = session.query(Finding).filter_by(id=finding_id).first()
        if not finding:
            raise ResourceNotFoundError(f"Finding '{finding_id}' not found.")

        # Assert tenant isolation via associated assessment
        get_assessment(session=session, org_id=org_id, assessment_id=finding.assessment_id)

        # Retrieve associated execution record
        execution = session.query(TestExecution).filter_by(id=finding.execution_id).first()

        # Retrieve associated forensic trace by hash reference
        trace = (
            session.query(ForensicTrace)
            .filter_by(assessment_id=finding.assessment_id, current_hash=finding.forensic_hash_ref)
            .first()
        )

        evidence = {
            "finding_id": finding.id,
            "assessment_id": finding.assessment_id,
            "title": finding.title,
            "category": finding.category,
            "severity": finding.severity,
            "confidence": finding.confidence,
            "evidence_excerpt": finding.evidence_excerpt,
            "forensic_hash_ref": finding.forensic_hash_ref,
            "trace_sequence": trace.sequence_index if trace else None,
            "trace_event_type": trace.event_type if trace else None,
            "trace_canonical_payload": trace.payload_data if trace else None,
            "raw_request_payload": execution.request_payload if execution else None,
            "raw_response_content": execution.raw_response if execution else None,
            "duration_ms": execution.duration_ms if execution else None,
            "risk_metrics": finding.risk_metrics,
            "created_at": finding.created_at.isoformat(),
        }

        if user:
            record_audit_log(
                session=session,
                org_id=org_id,
                user_id=user.id,
                action="FINDING_EVIDENCE_ACCESSED",
                resource_type="finding",
                resource_id=finding_id,
            )
            session.commit()

        return evidence


# Global singleton evidence manager
evidence_manager = EvidenceManager()

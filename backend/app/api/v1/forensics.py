"""Forensic evidence integrity, trace retrieval, and checkpoint verification APIs."""

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from backend.app.api.deps import RequirePermission, get_current_user, get_db
from backend.app.core.exceptions import ResourceNotFoundError
from backend.app.db.models.forensics import ForensicCheckpoint
from backend.app.db.models.tenant import OrganizationMembership, User
from backend.app.forensics.evidence import evidence_manager
from backend.app.forensics.keys import key_manager
from backend.app.forensics.verifier import ledger_verifier
from backend.app.schemas.forensics import (
    FindingEvidenceResponse,
    ForensicCheckpointResponse,
    ForensicTraceResponse,
    LedgerVerificationResponse,
    PublicKeyResponse,
)
from backend.app.services.assessment_service import get_assessment

router = APIRouter(prefix="/forensics", tags=["Forensic Ledger & Evidence"])


@router.get(
    "/assessments/{assessment_id}/traces",
    response_model=list[ForensicTraceResponse],
    summary="Get paginated hash-chained forensic events for an assessment",
)
def get_assessment_traces(
    assessment_id: str,
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    membership: OrganizationMembership = Depends(RequirePermission("assessment:read")),
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db),
) -> list[ForensicTraceResponse]:
    """Retrieve paginated cryptographic traces asserting tenant ownership and recording audit log."""
    traces = evidence_manager.get_assessment_traces(
        session=session,
        org_id=membership.org_id,
        assessment_id=assessment_id,
        user=current_user,
        offset=offset,
        limit=limit,
    )
    return [ForensicTraceResponse.model_validate(t) for t in traces]


@router.get(
    "/assessments/{assessment_id}/checkpoint",
    response_model=ForensicCheckpointResponse,
    summary="Get Ed25519-signed terminal checkpoint for an assessment",
)
def get_assessment_checkpoint(
    assessment_id: str,
    membership: OrganizationMembership = Depends(RequirePermission("assessment:read")),
    session: Session = Depends(get_db),
) -> ForensicCheckpointResponse:
    """Retrieve terminal checkpoint sealing the assessment event chain."""
    get_assessment(session=session, org_id=membership.org_id, assessment_id=assessment_id)
    checkpoint = (
        session.query(ForensicCheckpoint)
        .filter_by(assessment_id=assessment_id)
        .order_by(ForensicCheckpoint.created_at.desc())
        .first()
    )
    if not checkpoint:
        raise ResourceNotFoundError(f"No checkpoint found for assessment '{assessment_id}'.")
    return ForensicCheckpointResponse.model_validate(checkpoint)


@router.post(
    "/assessments/{assessment_id}/verify",
    response_model=LedgerVerificationResponse,
    summary="Verify cryptographic hash chain and Ed25519 terminal signature",
)
def verify_assessment_ledger(
    assessment_id: str,
    public_key_hex: str | None = Query(default=None, description="Optional public key override for external verification."),
    membership: OrganizationMembership = Depends(RequirePermission("assessment:read")),
    session: Session = Depends(get_db),
) -> LedgerVerificationResponse:
    """Evaluate assessment ledger against all 11 integrity and anti-tamper conditions."""
    get_assessment(session=session, org_id=membership.org_id, assessment_id=assessment_id)
    report = ledger_verifier.verify(
        session=session,
        assessment_id=assessment_id,
        expected_public_key_hex=public_key_hex,
    )
    return LedgerVerificationResponse(
        assessment_id=report.assessment_id,
        status=report.status,
        total_events_checked=report.total_events_checked,
        is_hash_chain_intact=report.is_hash_chain_intact,
        is_signature_valid=report.is_signature_valid,
        failure_reason=report.failure_reason,
        failed_sequence=report.failed_sequence,
        failed_event_id=report.failed_event_id,
        checkpoint_info=report.checkpoint_info,
        verification_timestamp=report.verification_timestamp,
        trust_assumptions=report.trust_assumptions,
    )


@router.get(
    "/public-keys",
    response_model=list[PublicKeyResponse],
    summary="List platform Ed25519 public keys for independent verification",
)
def list_verification_keys(
    session: Session = Depends(get_db),
) -> list[PublicKeyResponse]:
    """Retrieve platform public keys for independent off-site verification."""
    key_manager.get_or_create_active_key(session)
    keys = key_manager.list_public_keys(session=session)
    return [PublicKeyResponse.model_validate(k) for k in keys]


@router.get(
    "/evidence/findings/{finding_id}",
    response_model=FindingEvidenceResponse,
    summary="Get complete evidence provenance and raw payload for a finding",
)
def get_finding_provenance_evidence(
    finding_id: str,
    membership: OrganizationMembership = Depends(RequirePermission("assessment:read")),
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db),
) -> FindingEvidenceResponse:
    """Retrieve original execution request, raw response, forensic hash ref, and signals."""
    evidence = evidence_manager.get_finding_evidence(
        session=session,
        org_id=membership.org_id,
        finding_id=finding_id,
        user=current_user,
    )
    return FindingEvidenceResponse.model_validate(evidence)

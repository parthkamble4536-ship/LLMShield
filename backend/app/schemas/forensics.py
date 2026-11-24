"""Pydantic v2 schemas for forensic verification, ledger traces, checkpoints, and evidence."""

from datetime import datetime
from typing import Any
from pydantic import BaseModel, ConfigDict, Field


class ForensicTraceResponse(BaseModel):
    """Schema for a single forensic event in the hash-chained ledger."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    assessment_id: str
    sequence_index: int
    prev_hash: str
    current_hash: str
    event_type: str
    payload_data: str
    timestamp: datetime


class ForensicCheckpointResponse(BaseModel):
    """Schema for an Ed25519-signed terminal checkpoint."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    assessment_id: str
    total_events: int
    first_sequence: int
    last_sequence: int
    final_hash: str
    ledger_schema_version: str
    signing_key_id: str
    ed25519_signature: str
    created_at: datetime


class LedgerVerificationResponse(BaseModel):
    """Schema for complete cryptographic verification report."""

    assessment_id: str
    status: str  # VALID, INVALID, INCOMPLETE, UNVERIFIABLE
    total_events_checked: int
    is_hash_chain_intact: bool
    is_signature_valid: bool
    failure_reason: str | None = None
    failed_sequence: int | None = None
    failed_event_id: str | None = None
    checkpoint_info: dict[str, Any] | None = None
    verification_timestamp: str
    trust_assumptions: str


class PublicKeyResponse(BaseModel):
    """Schema for public key distribution for external independent verification."""

    key_id: str
    algorithm: str
    public_key_hex: str
    status: str
    created_at: str
    revoked_at: str | None = None


class FindingEvidenceResponse(BaseModel):
    """Schema for finding-associated raw evidence and forensic provenance."""

    finding_id: str
    assessment_id: str
    title: str
    category: str
    severity: str
    confidence: float
    evidence_excerpt: str
    forensic_hash_ref: str
    trace_sequence: int | None = None
    trace_event_type: str | None = None
    trace_canonical_payload: str | None = None
    raw_request_payload: str | None = None
    raw_response_content: str | None = None
    duration_ms: int | None = None
    risk_metrics: dict[str, Any] = Field(default_factory=dict)
    created_at: str

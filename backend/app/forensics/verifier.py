"""Forensic Ledger Integrity Verification Engine detecting 11 corruption and tampering conditions."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from typing import Any, Literal
from sqlalchemy.orm import Session

from backend.app.core.canonical_json import canonicalize, canonicalize_legacy_v1
from backend.app.core.crypto import format_checkpoint_timestamp, verify_checkpoint
from backend.app.core.logging import logger
from backend.app.db.models.assessment import Assessment, ForensicTrace
from backend.app.db.models.forensics import ForensicCheckpoint
from backend.app.forensics.keys import key_manager


VerificationStatus = Literal["VALID", "INVALID", "INCOMPLETE", "UNVERIFIABLE"]


@dataclass
class VerificationReport:
    """Comprehensive integrity report for an assessment's forensic event ledger."""

    assessment_id: str
    status: VerificationStatus
    total_events_checked: int
    is_hash_chain_intact: bool
    is_signature_valid: bool
    failure_reason: str | None = None
    failed_sequence: int | None = None
    failed_event_id: str | None = None
    checkpoint_info: dict[str, Any] | None = None
    verification_timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    trust_assumptions: str = (
        "Cryptographic hash chaining ensures internal ordering and tamper-evidence. "
        "Ed25519 terminal checkpoint signatures provide asymmetric proof of platform origin. "
        "A locally stored hash chain alone cannot prevent a privileged database administrator from "
        "rewriting the entire history without an independently published public key and off-site checkpoint retention."
    )


class LedgerIntegrityVerifier:
    """Evaluates the cryptographic integrity of assessment event chains and signed checkpoints."""

    GENESIS_HASH = "0" * 64

    def verify(
        self,
        session: Session,
        assessment_id: str,
        expected_public_key_hex: str | None = None,
        traces: list[ForensicTrace] | None = None,
    ) -> VerificationReport:
        """Verify the assessment event ledger against all 11 integrity conditions."""
        # 1. Fetch assessment
        assessment = session.query(Assessment).filter_by(id=assessment_id).first()
        if not assessment:
            return VerificationReport(
                assessment_id=assessment_id,
                status="UNVERIFIABLE",
                total_events_checked=0,
                is_hash_chain_intact=False,
                is_signature_valid=False,
                failure_reason=f"Assessment '{assessment_id}' not found.",
            )

        # 2. Fetch all traces ordered by sequence_index
        if traces is None:
            traces = (
                session.query(ForensicTrace)
                .filter_by(assessment_id=assessment_id)
                .order_by(ForensicTrace.sequence_index.asc())
                .all()
            )

        # 3. Fetch latest checkpoint if available
        checkpoint = (
            session.query(ForensicCheckpoint)
            .filter_by(assessment_id=assessment_id)
            .order_by(ForensicCheckpoint.created_at.desc())
            .first()
        )

        checkpoint_info: dict[str, Any] | None = None
        if checkpoint:
            checkpoint_info = {
                "checkpoint_id": checkpoint.id,
                "total_events": checkpoint.total_events,
                "first_sequence": checkpoint.first_sequence,
                "last_sequence": checkpoint.last_sequence,
                "final_hash": checkpoint.final_hash,
                "signing_key_id": checkpoint.signing_key_id,
                "signature": checkpoint.ed25519_signature[:16] + "...",
            }

        # Check for empty ledger
        if not traces:
            if assessment.status in ("COMPLETED", "FAILED"):
                return VerificationReport(
                    assessment_id=assessment_id,
                    status="INCOMPLETE",
                    total_events_checked=0,
                    is_hash_chain_intact=False,
                    is_signature_valid=False,
                    failure_reason="Assessment reached terminal state but contains zero forensic traces.",
                    checkpoint_info=checkpoint_info,
                )
            return VerificationReport(
                assessment_id=assessment_id,
                status="INCOMPLETE",
                total_events_checked=0,
                is_hash_chain_intact=True,
                is_signature_valid=False,
                failure_reason="Assessment has no recorded events yet.",
                checkpoint_info=checkpoint_info,
            )

        # --- 4. Verify Monotonic Sequence and Hash Chaining ---
        seen_sequences: set[int] = set()

        for i, trace in enumerate(traces):
            seq = trace.sequence_index

            # Condition 10: Mismatched assessment identifiers
            if trace.assessment_id != assessment_id:
                return VerificationReport(
                    assessment_id=assessment_id,
                    status="INVALID",
                    total_events_checked=i,
                    is_hash_chain_intact=False,
                    is_signature_valid=False,
                    failure_reason=f"Mismatched assessment ID on event: expected '{assessment_id}', found '{trace.assessment_id}'.",
                    failed_sequence=seq,
                    failed_event_id=trace.id,
                    checkpoint_info=checkpoint_info,
                )

            # Condition 6: Duplicate sequence numbers
            if seq in seen_sequences:
                return VerificationReport(
                    assessment_id=assessment_id,
                    status="INVALID",
                    total_events_checked=i,
                    is_hash_chain_intact=False,
                    is_signature_valid=False,
                    failure_reason=f"Duplicate sequence number detected: sequence {seq}.",
                    failed_sequence=seq,
                    failed_event_id=trace.id,
                    checkpoint_info=checkpoint_info,
                )
            seen_sequences.add(seq)

            # Condition 7 & 4: Sequence gaps or non-zero start
            if i == 0:
                if seq != 0:
                    return VerificationReport(
                        assessment_id=assessment_id,
                        status="INVALID",
                        total_events_checked=0,
                        is_hash_chain_intact=False,
                        is_signature_valid=False,
                        failure_reason=f"Sequence does not start at 0: starts at {seq}.",
                        failed_sequence=seq,
                        failed_event_id=trace.id,
                        checkpoint_info=checkpoint_info,
                    )
                # Condition 3: Broken genesis previous-hash reference
                if trace.prev_hash != self.GENESIS_HASH:
                    return VerificationReport(
                        assessment_id=assessment_id,
                        status="INVALID",
                        total_events_checked=0,
                        is_hash_chain_intact=False,
                        is_signature_valid=False,
                        failure_reason=f"Genesis event has invalid previous hash: '{trace.prev_hash}'.",
                        failed_sequence=seq,
                        failed_event_id=trace.id,
                        checkpoint_info=checkpoint_info,
                    )
            else:
                prev_trace = traces[i - 1]

                # Condition 5: Reordered events
                if seq <= prev_trace.sequence_index:
                    return VerificationReport(
                        assessment_id=assessment_id,
                        status="INVALID",
                        total_events_checked=i,
                        is_hash_chain_intact=False,
                        is_signature_valid=False,
                        failure_reason=f"Reordered events detected: sequence {seq} follows {prev_trace.sequence_index}.",
                        failed_sequence=seq,
                        failed_event_id=trace.id,
                        checkpoint_info=checkpoint_info,
                    )

                # Condition 4: Missing event / Sequence gap
                if seq != prev_trace.sequence_index + 1:
                    return VerificationReport(
                        assessment_id=assessment_id,
                        status="INVALID",
                        total_events_checked=i,
                        is_hash_chain_intact=False,
                        is_signature_valid=False,
                        failure_reason=f"Sequence gap detected: sequence jumped from {prev_trace.sequence_index} to {seq}.",
                        failed_sequence=seq,
                        failed_event_id=trace.id,
                        checkpoint_info=checkpoint_info,
                    )

                # Condition 3: Broken previous-hash reference
                if trace.prev_hash != prev_trace.current_hash:
                    return VerificationReport(
                        assessment_id=assessment_id,
                        status="INVALID",
                        total_events_checked=i,
                        is_hash_chain_intact=False,
                        is_signature_valid=False,
                        failure_reason=(
                            f"Broken previous-hash reference at sequence {seq}: "
                            f"expected '{prev_trace.current_hash}', got '{trace.prev_hash}'."
                        ),
                        failed_sequence=seq,
                        failed_event_id=trace.id,
                        checkpoint_info=checkpoint_info,
                    )

            # Condition 1 & 2: Modified event payload or altered event hash
            # Verify payload is valid JSON and recompute hash
            try:
                # Re-canonicalize the stored payload bytes
                payload_json = json.loads(trace.payload_data)
                canonical_bytes = canonicalize(payload_json)
            except Exception as e:
                return VerificationReport(
                    assessment_id=assessment_id,
                    status="INVALID",
                    total_events_checked=i,
                    is_hash_chain_intact=False,
                    is_signature_valid=False,
                    failure_reason=f"Payload corruption at sequence {seq}: non-canonical or malformed JSON ({e}).",
                    failed_sequence=seq,
                    failed_event_id=trace.id,
                    checkpoint_info=checkpoint_info,
                )

            recomputed_hash = hashlib.sha256(
                trace.prev_hash.encode("utf-8") + canonical_bytes
            ).hexdigest()

            if trace.current_hash != recomputed_hash:
                # Backward compatibility: accept untouched traces originally sealed with legacy v1 float rules
                legacy_bytes = canonicalize_legacy_v1(payload_json)
                legacy_hash = hashlib.sha256(
                    trace.prev_hash.encode("utf-8") + legacy_bytes
                ).hexdigest()
                if not (
                    trace.payload_data.encode("utf-8") == legacy_bytes
                    and trace.current_hash == legacy_hash
                ):
                    return VerificationReport(
                        assessment_id=assessment_id,
                        status="INVALID",
                        total_events_checked=i,
                        is_hash_chain_intact=False,
                        is_signature_valid=False,
                        failure_reason=(
                            f"Cryptographic hash mismatch at sequence {seq}: "
                            f"stored '{trace.current_hash}', recomputed '{recomputed_hash}'. "
                            "Event payload or hash has been tampered with."
                        ),
                        failed_sequence=seq,
                        failed_event_id=trace.id,
                        checkpoint_info=checkpoint_info,
                    )

        # All events verified intact
        total_events_count = len(traces)
        final_trace = traces[-1]

        # --- 5. Verify Terminal Checkpoint ---
        if not checkpoint:
            # Condition 11: Missing checkpoint
            if assessment.status in ("COMPLETED", "FAILED"):
                return VerificationReport(
                    assessment_id=assessment_id,
                    status="INCOMPLETE",
                    total_events_checked=total_events_count,
                    is_hash_chain_intact=True,
                    is_signature_valid=False,
                    failure_reason="Assessment reached terminal status but lacks a signed terminal checkpoint.",
                    checkpoint_info=None,
                )
            # Pending or Running assessment without checkpoint is valid but incomplete
            return VerificationReport(
                assessment_id=assessment_id,
                status="VALID",
                total_events_checked=total_events_count,
                is_hash_chain_intact=True,
                is_signature_valid=False,
                checkpoint_info=None,
            )

        # Condition 8: Truncated event chains
        if total_events_count < checkpoint.total_events or final_trace.sequence_index != checkpoint.last_sequence:
            return VerificationReport(
                assessment_id=assessment_id,
                status="INVALID",
                total_events_checked=total_events_count,
                is_hash_chain_intact=True,
                is_signature_valid=False,
                failure_reason=(
                    f"Truncated ledger chain detected: checkpoint expects {checkpoint.total_events} events "
                    f"ending at seq {checkpoint.last_sequence}, but found {total_events_count} events "
                    f"ending at seq {final_trace.sequence_index}."
                ),
                checkpoint_info=checkpoint_info,
            )

        # Condition 11: Inconsistent final hash
        if final_trace.current_hash != checkpoint.final_hash:
            return VerificationReport(
                assessment_id=assessment_id,
                status="INVALID",
                total_events_checked=total_events_count,
                is_hash_chain_intact=True,
                is_signature_valid=False,
                failure_reason=(
                    f"Terminal hash mismatch: last event hash '{final_trace.current_hash}' "
                    f"does not match checkpoint final hash '{checkpoint.final_hash}'."
                ),
                checkpoint_info=checkpoint_info,
            )

        # Condition 9: Invalid Ed25519 signature
        pub_key = None
        if expected_public_key_hex:
            from backend.app.core.crypto import hex_to_public_key
            pub_key = hex_to_public_key(expected_public_key_hex)
        else:
            pub_key = key_manager.get_public_key_by_id(session, checkpoint.signing_key_id)

        if not pub_key:
            return VerificationReport(
                assessment_id=assessment_id,
                status="UNVERIFIABLE",
                total_events_checked=total_events_count,
                is_hash_chain_intact=True,
                is_signature_valid=False,
                failure_reason=f"Public key for KID '{checkpoint.signing_key_id}' not found.",
                checkpoint_info=checkpoint_info,
            )

        # Re-construct canonical checkpoint payload
        checkpoint_envelope = {
            "assessment_id": assessment_id,
            "final_hash": checkpoint.final_hash,
            "first_sequence": checkpoint.first_sequence,
            "last_sequence": checkpoint.last_sequence,
            "ledger_schema_version": checkpoint.ledger_schema_version,
            "signing_key_id": checkpoint.signing_key_id,
            "timestamp": format_checkpoint_timestamp(checkpoint.created_at),
            "total_events": checkpoint.total_events,
        }
        canonical_checkpoint_bytes = canonicalize(checkpoint_envelope)

        is_sig_valid = verify_checkpoint(
            public_key=pub_key,
            signature_hex=checkpoint.ed25519_signature,
            data=canonical_checkpoint_bytes,
        )

        if not is_sig_valid:
            return VerificationReport(
                assessment_id=assessment_id,
                status="INVALID",
                total_events_checked=total_events_count,
                is_hash_chain_intact=True,
                is_signature_valid=False,
                failure_reason="Ed25519 signature verification failed on terminal checkpoint.",
                checkpoint_info=checkpoint_info,
            )

        # Completely valid
        return VerificationReport(
            assessment_id=assessment_id,
            status="VALID",
            total_events_checked=total_events_count,
            is_hash_chain_intact=True,
            is_signature_valid=True,
            checkpoint_info=checkpoint_info,
        )


# Global singleton verifier instance
ledger_verifier = LedgerIntegrityVerifier()

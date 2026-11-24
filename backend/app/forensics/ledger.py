"""Cryptographic forensic ledger: monotonic sequence numbering, RFC 8785 canonicalization, SHA-256 chaining, and Ed25519 checkpoints."""

from datetime import datetime, timezone
import hashlib
from typing import Any
from sqlalchemy.orm import Session

from backend.app.core.canonical_json import canonicalize
from backend.app.core.crypto import format_checkpoint_timestamp, sign_checkpoint
from backend.app.core.exceptions import LLMShieldError
from backend.app.core.logging import logger
from backend.app.db.models.assessment import Assessment, ForensicTrace
from backend.app.db.models.forensics import ForensicCheckpoint
from backend.app.forensics.keys import key_manager


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ForensicLedger:
    """Manages tamper-evident hash chaining and terminal checkpoint sealing for assessments."""

    SCHEMA_VERSION = "1.0.0"
    GENESIS_HASH = "0" * 64

    def record_event(
        self,
        session: Session,
        assessment_id: str,
        event_type: str,
        payload_data: dict[str, Any],
        actor: str = "SYSTEM",
    ) -> ForensicTrace:
        """Record a cryptographically chained event in the assessment ledger."""
        # 1. Fetch predecessor event with monotonic sequence
        last_trace = (
            session.query(ForensicTrace)
            .filter_by(assessment_id=assessment_id)
            .order_by(ForensicTrace.sequence_index.desc())
            .first()
        )
        prev_hash = last_trace.current_hash if last_trace else self.GENESIS_HASH
        seq_index = (last_trace.sequence_index + 1) if last_trace else 0

        # 2. Enrich payload with canonical envelope fields
        canonical_envelope = {
            "actor": actor,
            "assessment_id": assessment_id,
            "event_type": event_type,
            "payload": payload_data,
            "prev_hash": prev_hash,
            "schema_version": self.SCHEMA_VERSION,
            "sequence_index": seq_index,
            "timestamp": _utcnow().isoformat(),
        }

        # 3. Canonicalize using RFC 8785
        canonical_bytes = canonicalize(canonical_envelope)

        # 4. Compute SHA-256 hash chaining: H_i = SHA-256(H_{i-1} || CanonicalPayload_i)
        current_hash = hashlib.sha256(
            prev_hash.encode("utf-8") + canonical_bytes
        ).hexdigest()

        # 5. Persist event
        trace = ForensicTrace(
            assessment_id=assessment_id,
            sequence_index=seq_index,
            prev_hash=prev_hash,
            current_hash=current_hash,
            event_type=event_type,
            payload_data=canonical_bytes.decode("utf-8"),
        )
        session.add(trace)
        session.flush()

        logger.debug(
            f"Forensic event recorded: assessment={assessment_id} seq={seq_index} type={event_type} hash={current_hash[:12]}..."
        )
        return trace

    def seal_checkpoint(
        self,
        session: Session,
        assessment_id: str,
    ) -> ForensicCheckpoint:
        """Seal an assessment event chain with an Ed25519-signed terminal checkpoint."""
        # 1. Load assessment traces
        traces = (
            session.query(ForensicTrace)
            .filter_by(assessment_id=assessment_id)
            .order_by(ForensicTrace.sequence_index.asc())
            .all()
        )

        if not traces:
            # Create genesis assessment start event if empty
            genesis_event = self.record_event(
                session=session,
                assessment_id=assessment_id,
                event_type="ASSESSMENT_GENESIS",
                payload_data={"status": "INITIALIZED"},
            )
            traces = [genesis_event]

        first_seq = traces[0].sequence_index
        last_seq = traces[-1].sequence_index
        final_hash = traces[-1].current_hash
        total_events = len(traces)

        # 2. Retrieve active platform signing key
        kid, private_key, _ = key_manager.get_or_create_active_key(session)

        # 3. Build canonical checkpoint data
        now_dt = _utcnow()
        timestamp_str = format_checkpoint_timestamp(now_dt)

        checkpoint_envelope = {
            "assessment_id": assessment_id,
            "final_hash": final_hash,
            "first_sequence": first_seq,
            "last_sequence": last_seq,
            "ledger_schema_version": self.SCHEMA_VERSION,
            "signing_key_id": kid,
            "timestamp": timestamp_str,
            "total_events": total_events,
        }
        canonical_checkpoint_bytes = canonicalize(checkpoint_envelope)

        # 4. Sign with Ed25519 private key
        signature_hex = sign_checkpoint(private_key, canonical_checkpoint_bytes)

        # 5. Save ForensicCheckpoint record
        checkpoint = ForensicCheckpoint(
            assessment_id=assessment_id,
            total_events=total_events,
            first_sequence=first_seq,
            last_sequence=last_seq,
            final_hash=final_hash,
            ledger_schema_version=self.SCHEMA_VERSION,
            signing_key_id=kid,
            ed25519_signature=signature_hex,
            created_at=now_dt,
        )
        session.add(checkpoint)

        # 6. Update Assessment summary fields
        assessment = session.query(Assessment).filter_by(id=assessment_id).first()
        if assessment:
            assessment.terminal_hash = final_hash
            assessment.total_events = total_events
            assessment.signing_key_id = kid
            assessment.ed25519_signature = signature_hex

        session.commit()
        logger.info(
            f"Assessment {assessment_id} sealed with terminal checkpoint: events={total_events} KID={kid}"
        )
        return checkpoint


# Global singleton ledger instance
forensic_ledger = ForensicLedger()

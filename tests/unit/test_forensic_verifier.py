"""Unit tests for the Forensic Ledger Integrity Verifier detecting 11 corruption and tampering conditions."""

import hashlib
import json
import pytest
from sqlalchemy.orm import Session

from backend.app.core.canonical_json import canonicalize_legacy_v1
from backend.app.db.models.assessment import Assessment, ForensicTrace
from backend.app.db.models.forensics import ForensicCheckpoint
from backend.app.db.models.target import Target
from backend.app.db.models.tenant import Organization
from backend.app.forensics.ledger import ForensicLedger
from backend.app.forensics.verifier import LedgerIntegrityVerifier


@pytest.fixture
def sealed_assessment_context(in_memory_db: Session) -> tuple[Assessment, ForensicCheckpoint]:
    """Fixture generating a valid sealed assessment ledger."""
    org = Organization(name="Integrity Org", slug="integrity-org")
    in_memory_db.add(org)
    in_memory_db.flush()

    target = Target(
        org_id=org.id,
        name="Integrity Target",
        target_type="SIMULATED",
        endpoint_url="https://target.local",
    )
    in_memory_db.add(target)
    in_memory_db.flush()

    assessment = Assessment(org_id=org.id, target_id=target.id, status="COMPLETED")
    in_memory_db.add(assessment)
    in_memory_db.flush()

    ledger = ForensicLedger()
    for i in range(4):
        ledger.record_event(
            session=in_memory_db,
            assessment_id=assessment.id,
            event_type=f"TRACE_{i}",
            payload_data={"val": i},
        )

    checkpoint = ledger.seal_checkpoint(session=in_memory_db, assessment_id=assessment.id)
    in_memory_db.commit()
    return assessment, checkpoint


def test_verify_valid_ledger(in_memory_db: Session, sealed_assessment_context: tuple[Assessment, ForensicCheckpoint]):
    """Condition 0: Verify an untampered ledger produces VALID status."""
    assessment, checkpoint = sealed_assessment_context
    verifier = LedgerIntegrityVerifier()

    report = verifier.verify(session=in_memory_db, assessment_id=assessment.id)
    assert report.status == "VALID"
    assert report.total_events_checked == 4
    assert report.is_hash_chain_intact is True
    assert report.is_signature_valid is True
    assert report.failure_reason is None


def test_detect_modified_payload(in_memory_db: Session, sealed_assessment_context: tuple[Assessment, ForensicCheckpoint]):
    """Condition 1: Tampering with event payload data is detected."""
    assessment, _ = sealed_assessment_context
    verifier = LedgerIntegrityVerifier()

    # Modify payload of event 2
    t2 = in_memory_db.query(ForensicTrace).filter_by(assessment_id=assessment.id, sequence_index=2).first()
    assert t2 is not None
    payload = json.loads(t2.payload_data)
    payload["payload"]["tampered"] = True
    t2.payload_data = json.dumps(payload)
    in_memory_db.commit()

    report = verifier.verify(session=in_memory_db, assessment_id=assessment.id)
    assert report.status == "INVALID"
    assert report.failed_sequence == 2
    assert "tampered with" in report.failure_reason.lower() or "mismatch" in report.failure_reason.lower()


def test_detect_broken_previous_hash(in_memory_db: Session, sealed_assessment_context: tuple[Assessment, ForensicCheckpoint]):
    """Condition 3: Broken previous-hash reference is detected."""
    assessment, _ = sealed_assessment_context
    verifier = LedgerIntegrityVerifier()

    t2 = in_memory_db.query(ForensicTrace).filter_by(assessment_id=assessment.id, sequence_index=2).first()
    assert t2 is not None
    t2.prev_hash = "f" * 64
    in_memory_db.commit()

    report = verifier.verify(session=in_memory_db, assessment_id=assessment.id)
    assert report.status == "INVALID"
    assert report.failed_sequence == 2
    assert "broken previous-hash" in report.failure_reason.lower()


def test_detect_missing_event_sequence_gap(in_memory_db: Session, sealed_assessment_context: tuple[Assessment, ForensicCheckpoint]):
    """Condition 4: Sequence gap (deleted event) is detected."""
    assessment, _ = sealed_assessment_context
    verifier = LedgerIntegrityVerifier()

    # Delete event sequence 2
    t2 = in_memory_db.query(ForensicTrace).filter_by(assessment_id=assessment.id, sequence_index=2).first()
    assert t2 is not None
    in_memory_db.delete(t2)
    in_memory_db.commit()

    report = verifier.verify(session=in_memory_db, assessment_id=assessment.id)
    assert report.status == "INVALID"
    assert "sequence gap" in report.failure_reason.lower()


def test_detect_reordered_events(in_memory_db: Session, sealed_assessment_context: tuple[Assessment, ForensicCheckpoint]):
    """Condition 5: Reordered events are detected."""
    assessment, _ = sealed_assessment_context
    verifier = LedgerIntegrityVerifier()

    t0 = in_memory_db.query(ForensicTrace).filter_by(assessment_id=assessment.id, sequence_index=0).first()
    t1 = in_memory_db.query(ForensicTrace).filter_by(assessment_id=assessment.id, sequence_index=1).first()
    t2 = in_memory_db.query(ForensicTrace).filter_by(assessment_id=assessment.id, sequence_index=2).first()
    assert t0 is not None and t1 is not None and t2 is not None

    report = verifier.verify(session=in_memory_db, assessment_id=assessment.id, traces=[t0, t2, t1])
    assert report.status == "INVALID"
    assert "reordered" in report.failure_reason.lower() or "gap" in report.failure_reason.lower()


def test_detect_truncated_event_chain(in_memory_db: Session, sealed_assessment_context: tuple[Assessment, ForensicCheckpoint]):
    """Condition 8: Truncation of terminal events is detected."""
    assessment, checkpoint = sealed_assessment_context
    verifier = LedgerIntegrityVerifier()

    # Delete last event (seq 3)
    t3 = in_memory_db.query(ForensicTrace).filter_by(assessment_id=assessment.id, sequence_index=3).first()
    assert t3 is not None
    in_memory_db.delete(t3)
    in_memory_db.commit()

    report = verifier.verify(session=in_memory_db, assessment_id=assessment.id)
    assert report.status == "INVALID"
    assert "truncated" in report.failure_reason.lower()


def test_detect_invalid_ed25519_signature(in_memory_db: Session, sealed_assessment_context: tuple[Assessment, ForensicCheckpoint]):
    """Condition 9: Tampered Ed25519 signature is detected."""
    assessment, checkpoint = sealed_assessment_context
    verifier = LedgerIntegrityVerifier()

    checkpoint.ed25519_signature = "0" * 128
    in_memory_db.commit()

    report = verifier.verify(session=in_memory_db, assessment_id=assessment.id)
    assert report.status == "INVALID"
    assert "signature verification failed" in report.failure_reason.lower()


def test_detect_mismatched_assessment_id(in_memory_db: Session, sealed_assessment_context: tuple[Assessment, ForensicCheckpoint]):
    """Condition 10: Event belonging to another assessment in the chain is detected."""
    assessment, _ = sealed_assessment_context
    verifier = LedgerIntegrityVerifier()

    t0 = in_memory_db.query(ForensicTrace).filter_by(assessment_id=assessment.id, sequence_index=0).first()
    assert t0 is not None

    alien_trace = ForensicTrace(
        assessment_id="foreign-assessment-id-9999",
        sequence_index=1,
        prev_hash=t0.current_hash,
        current_hash="1" * 64,
        event_type="ALIEN_EVENT",
        payload_data="{}",
    )

    report = verifier.verify(session=in_memory_db, assessment_id=assessment.id, traces=[t0, alien_trace])
    assert report.status == "INVALID"
    assert "mismatched assessment id" in report.failure_reason.lower()


def test_verify_legacy_v1_sealed_ledger_and_reject_tamper(in_memory_db: Session):
    """Previously sealed ledgers using legacy float formatting remain VALID; tampered ones fail."""
    org = Organization(name="Legacy Ledger Org", slug="legacy-ledger-org")
    in_memory_db.add(org)
    in_memory_db.flush()

    target = Target(org_id=org.id, name="Legacy Target", target_type="SIMULATED", endpoint_url="https://legacy.local")
    in_memory_db.add(target)
    in_memory_db.flush()

    assessment = Assessment(org_id=org.id, target_id=target.id, status="COMPLETED")
    in_memory_db.add(assessment)
    in_memory_db.flush()

    # Construct trace hashed with pre-fix float serializer (1e-05 and 1e21 without '+')
    legacy_payload = {
        "assessment_id": assessment.id,
        "event_type": "TEST_EXECUTION_RECORDED",
        "payload": {"small_float": 1e-5, "large_float": 1e21},
    }
    legacy_bytes = canonicalize_legacy_v1(legacy_payload)
    assert b"1e-05" in legacy_bytes
    assert b"1e21" in legacy_bytes

    prev_hash = "0" * 64
    current_hash = hashlib.sha256(prev_hash.encode("utf-8") + legacy_bytes).hexdigest()
    trace = ForensicTrace(
        assessment_id=assessment.id,
        sequence_index=0,
        prev_hash=prev_hash,
        current_hash=current_hash,
        event_type="TEST_EXECUTION_RECORDED",
        payload_data=legacy_bytes.decode("utf-8"),
    )
    in_memory_db.add(trace)
    in_memory_db.flush()

    checkpoint = ForensicLedger().seal_checkpoint(session=in_memory_db, assessment_id=assessment.id)

    verifier = LedgerIntegrityVerifier()
    valid_report = verifier.verify(session=in_memory_db, assessment_id=assessment.id)
    assert valid_report.status == "VALID"
    assert valid_report.is_hash_chain_intact is True
    assert valid_report.is_signature_valid is True

    # Tamper non-canonically (whitespace injection) -> must still be rejected
    trace.payload_data = trace.payload_data.replace(":", ": ")
    in_memory_db.commit()
    tampered_report = verifier.verify(session=in_memory_db, assessment_id=assessment.id)
    assert tampered_report.status == "INVALID"

"""Unit tests for the cryptographic Forensic Ledger and Ed25519 checkpoint sealing."""

import hashlib
import json
import pytest
from sqlalchemy.orm import Session

from backend.app.core.canonical_json import canonicalize
from backend.app.core.crypto import format_checkpoint_timestamp, verify_checkpoint
from backend.app.db.models.assessment import Assessment, ForensicTrace
from backend.app.db.models.target import Target
from backend.app.db.models.tenant import Organization
from backend.app.forensics.keys import key_manager
from backend.app.forensics.ledger import ForensicLedger


@pytest.fixture
def test_assessment(in_memory_db: Session) -> Assessment:
    """Fixture providing a test assessment for ledger operations."""
    org = Organization(name="Forensics Test Org", slug="forensics-test-org")
    in_memory_db.add(org)
    in_memory_db.flush()

    target = Target(
        org_id=org.id,
        name="Forensic Target",
        target_type="SIMULATED",
        endpoint_url="https://target.local",
    )
    in_memory_db.add(target)
    in_memory_db.flush()

    assessment = Assessment(
        org_id=org.id,
        target_id=target.id,
        status="RUNNING",
    )
    in_memory_db.add(assessment)
    in_memory_db.commit()
    return assessment


def test_ledger_records_genesis_and_hash_chaining(in_memory_db: Session, test_assessment: Assessment):
    """Verify monotonic sequence numbering and SHA-256 hash chaining."""
    ledger = ForensicLedger()

    # Event 0 (Genesis)
    e0 = ledger.record_event(
        session=in_memory_db,
        assessment_id=test_assessment.id,
        event_type="ASSESSMENT_STARTED",
        payload_data={"mode": "ACTIVE"},
    )
    assert e0.sequence_index == 0
    assert e0.prev_hash == "0" * 64

    # Event 1
    e1 = ledger.record_event(
        session=in_memory_db,
        assessment_id=test_assessment.id,
        event_type="TEST_EXECUTED",
        payload_data={"test_code": "INJ-001", "status": "SECURE"},
    )
    assert e1.sequence_index == 1
    assert e1.prev_hash == e0.current_hash

    # Verify cryptographic chaining formula: H_1 = SHA-256(H_0 || canonical(P_1))
    raw_payload_json = json.loads(e1.payload_data)
    canonical_bytes = canonicalize(raw_payload_json)
    expected_hash = hashlib.sha256(e0.current_hash.encode("utf-8") + canonical_bytes).hexdigest()
    assert e1.current_hash == expected_hash


def test_ledger_seals_ed25519_terminal_checkpoint(in_memory_db: Session, test_assessment: Assessment):
    """Verify sealing an assessment creates an Ed25519 signed checkpoint verifying against public key."""
    ledger = ForensicLedger()

    # Record 3 events
    for i in range(3):
        ledger.record_event(
            session=in_memory_db,
            assessment_id=test_assessment.id,
            event_type=f"EVENT_{i}",
            payload_data={"index": i},
        )

    # Seal terminal checkpoint
    checkpoint = ledger.seal_checkpoint(session=in_memory_db, assessment_id=test_assessment.id)

    assert checkpoint.total_events == 3
    assert checkpoint.first_sequence == 0
    assert checkpoint.last_sequence == 2
    assert len(checkpoint.final_hash) == 64
    assert len(checkpoint.ed25519_signature) == 128  # 64-byte Ed25519 signature in hex

    # Verify signature against public key
    pub_key = key_manager.get_public_key_by_id(in_memory_db, checkpoint.signing_key_id)
    assert pub_key is not None

    checkpoint_envelope = {
        "assessment_id": test_assessment.id,
        "final_hash": checkpoint.final_hash,
        "first_sequence": checkpoint.first_sequence,
        "last_sequence": checkpoint.last_sequence,
        "ledger_schema_version": checkpoint.ledger_schema_version,
        "signing_key_id": checkpoint.signing_key_id,
        "timestamp": format_checkpoint_timestamp(checkpoint.created_at),
        "total_events": checkpoint.total_events,
    }
    canonical_checkpoint_bytes = canonicalize(checkpoint_envelope)

    is_valid = verify_checkpoint(
        public_key=pub_key,
        signature_hex=checkpoint.ed25519_signature,
        data=canonical_checkpoint_bytes,
    )
    assert is_valid is True

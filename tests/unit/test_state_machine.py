"""Unit tests for assessment lifecycle state machine."""

import pytest
from backend.app.core.exceptions import InvalidStateTransitionError
from backend.app.engine.state_machine import validate_state_transition


def test_valid_state_transitions():
    """Verify permissible lifecycle state progressions."""
    # PENDING -> RUNNING
    validate_state_transition("PENDING", "RUNNING")
    # PENDING -> ABORTED
    validate_state_transition("PENDING", "ABORTED")
    # RUNNING -> COMPLETED
    validate_state_transition("RUNNING", "COMPLETED")
    # RUNNING -> FAILED
    validate_state_transition("RUNNING", "FAILED")
    # RUNNING -> ABORTED
    validate_state_transition("RUNNING", "ABORTED")


def test_terminal_states_cannot_restart():
    """Verify terminal assessment states (COMPLETED, FAILED, ABORTED) are immutable."""
    terminal_states = ["COMPLETED", "FAILED", "ABORTED"]
    targets = ["PENDING", "RUNNING", "COMPLETED", "FAILED", "ABORTED"]

    for term in terminal_states:
        for tgt in targets:
            with pytest.raises(InvalidStateTransitionError) as exc_info:
                validate_state_transition(term, tgt)
            assert "Illegal assessment state transition" in str(exc_info.value)

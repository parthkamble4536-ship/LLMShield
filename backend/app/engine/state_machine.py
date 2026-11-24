"""Assessment lifecycle state machine and transition validation."""

from typing import Literal
from backend.app.core.exceptions import InvalidStateTransitionError

AssessmentState = Literal["PENDING", "RUNNING", "COMPLETED", "FAILED", "ABORTED"]

# Legal state transitions
VALID_TRANSITIONS: dict[str, set[str]] = {
    "PENDING": {"RUNNING", "ABORTED"},
    "RUNNING": {"COMPLETED", "FAILED", "ABORTED"},
    "COMPLETED": set(),  # Terminal state: cannot restart
    "FAILED": set(),     # Terminal state
    "ABORTED": set(),    # Terminal state
}


def validate_state_transition(current_state: str, new_state: str) -> None:
    """Validate that transition from current_state to new_state is permissible.

    Raises:
        InvalidStateTransitionError: If transition violates lifecycle rules.
    """
    valid_next = VALID_TRANSITIONS.get(current_state, set())
    if new_state not in valid_next:
        raise InvalidStateTransitionError(
            f"Illegal assessment state transition from '{current_state}' to '{new_state}'. "
            f"Terminal states cannot restart or transition."
        )

"""Unit tests for standardized domain exceptions and RFC 7807 Problem Details."""

from backend.app.core.exceptions import (
    LLMShieldError,
    SSRFProtectionViolation,
    TargetScopeViolation,
    AuthorizationRequiredError,
    TamperDetectedError,
    InvalidStateTransitionError,
    CanonicalSerializationError,
)


def test_base_problem_details():
    err = LLMShieldError("Generic error occurred")
    problem = err.to_problem_details()

    assert problem["status"] == 500
    assert problem["title"] == "INTERNAL_ERROR"
    assert problem["detail"] == "Generic error occurred"
    assert "type" in problem


def test_ssrf_problem_details():
    err = SSRFProtectionViolation(
        "Private IP range blocked",
        extra={"ip": "10.0.0.1", "policy": "EXTERNAL_DEFAULT"},
    )
    problem = err.to_problem_details()

    assert problem["status"] == 400
    assert problem["title"] == "SSRF_PROTECTION_VIOLATION"
    assert problem["detail"] == "Private IP range blocked"
    assert problem["invalid_params"] == {"ip": "10.0.0.1", "policy": "EXTERNAL_DEFAULT"}


def test_tamper_detected_problem_details():
    err = TamperDetectedError("Chain broken at sequence index 5")
    problem = err.to_problem_details()

    assert problem["status"] == 409
    assert problem["title"] == "TAMPER_DETECTED"
    assert "sequence index 5" in problem["detail"]


def test_canonical_serialization_error():
    err = CanonicalSerializationError("NaN is not valid in RFC 8785 JSON")
    problem = err.to_problem_details()

    assert problem["status"] == 422
    assert problem["title"] == "CANONICAL_SERIALIZATION_ERROR"

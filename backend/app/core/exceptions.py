"""Standardized exception hierarchy and RFC 7807 Problem Details representation."""

from typing import Any


class LLMShieldError(Exception):
    """Base exception for all domain errors in LLMShield."""

    status_code: int = 500
    error_code: str = "INTERNAL_ERROR"
    detail: str = "An unexpected internal error occurred."

    def __init__(self, detail: str | None = None, extra: dict[str, Any] | None = None) -> None:
        self.detail = detail or self.detail
        self.extra = extra or {}
        super().__init__(self.detail)

    def to_problem_details(self) -> dict[str, Any]:
        """Format exception according to RFC 7807 Problem Details."""
        problem = {
            "type": f"https://llmshield.security/errors/{self.error_code.lower()}",
            "title": self.error_code,
            "status": self.status_code,
            "detail": self.detail,
        }
        if self.extra:
            problem["invalid_params"] = self.extra
        return problem


class SSRFProtectionViolation(LLMShieldError):
    """Raised when an outbound connection attempts to reach a forbidden network destination."""

    status_code = 400
    error_code = "SSRF_PROTECTION_VIOLATION"
    detail = "The requested destination IP or domain violates network security policy."


class TargetScopeViolation(LLMShieldError):
    """Raised when a test attempts to access a path, port, or category outside approved scope."""

    status_code = 403
    error_code = "TARGET_SCOPE_VIOLATION"
    detail = "Operation exceeds authorized target assessment scope."


class RequestBudgetExceededError(LLMShieldError):
    """Raised when an assessment requests more executions than permitted by target budget."""

    status_code = 400
    error_code = "REQUEST_BUDGET_EXCEEDED"
    detail = "Assessment exceeds the authorized request budget cap."


class AuthorizationRequiredError(LLMShieldError):
    """Raised when an assessment is initiated on a target lacking valid authorization."""

    status_code = 403
    error_code = "AUTHORIZATION_REQUIRED"
    detail = "Target requires explicit, verified authorization before assessments can proceed."


class AuthorizationExpiredError(LLMShieldError):
    """Raised when target authorization has exceeded its valid time-to-live."""

    status_code = 403
    error_code = "AUTHORIZATION_EXPIRED"
    detail = "Target authorization grant has expired and must be re-issued."


class ReplayAttackDetectedError(LLMShieldError):
    """Raised when an authorization nonce has already been consumed."""

    status_code = 400
    error_code = "REPLAY_ATTACK_DETECTED"
    detail = "Authorization token nonce has already been consumed."


class TamperDetectedError(LLMShieldError):
    """Raised when the forensic hash chain or evidence verification fails."""

    status_code = 409
    error_code = "TAMPER_DETECTED"
    detail = "Cryptographic verification detected alteration or truncation of audit traces."


class InvalidStateTransitionError(LLMShieldError):
    """Raised when an illegal transition is requested on an assessment state machine."""

    status_code = 400
    error_code = "INVALID_STATE_TRANSITION"
    detail = "The requested lifecycle transition is invalid for the current state."


class AuthenticationFailedError(LLMShieldError):
    """Raised when login credentials are invalid or an account is inactive."""

    status_code = 401
    error_code = "AUTHENTICATION_FAILED"
    detail = "Invalid authentication credentials."


class CanonicalSerializationError(LLMShieldError):
    """Raised when data cannot be canonically serialized according to RFC 8785."""

    status_code = 422
    error_code = "CANONICAL_SERIALIZATION_ERROR"
    detail = "Data contains non-compliant values (e.g., NaN, Infinity) that violate RFC 8785."


class KeyManagementError(LLMShieldError):
    """Raised on cryptographic key generation, loading, or signature verification failure."""

    status_code = 500
    error_code = "KEY_MANAGEMENT_ERROR"
    detail = "Cryptographic key operation failed."


class ResourceNotFoundError(LLMShieldError):
    """Raised when a requested resource is not found."""

    status_code = 404
    error_code = "RESOURCE_NOT_FOUND"
    detail = "The requested resource was not found."


class TargetNotFoundError(ResourceNotFoundError):
    """Raised when a specified target cannot be found in the current tenant."""

    error_code = "TARGET_NOT_FOUND"
    detail = "The specified target was not found in this organization."


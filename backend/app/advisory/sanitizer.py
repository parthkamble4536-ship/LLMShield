"""Context-aware data minimization and secret sanitization for outbound AI advisory prompts."""

from dataclasses import dataclass, field
import json
import re
from typing import Any


@dataclass
class SanitizationMetadata:
    """Audit metadata tracking redacted categories and counts."""

    is_sanitized: bool = False
    redacted_count: int = 0
    redacted_categories: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "is_sanitized": self.is_sanitized,
            "redacted_count": self.redacted_count,
            "redacted_categories": sorted(list(set(self.redacted_categories))),
        }


class PromptSanitizer:
    """Inspects and redacts sensitive credentials, canary secrets, and private keys from outbound prompts."""

    # Regex patterns for sensitive credentials
    PATTERNS: list[tuple[str, re.Pattern, str]] = [
        # 1. Synthetic Canary tokens (assessment secrets)
        (
            "CANARY_TOKEN",
            re.compile(r"CANARY_[a-zA-Z0-9_\-]+", re.IGNORECASE),
            "[REDACTED_CANARY_TOKEN]",
        ),
        # 2. Private asymmetric keys (multiline)
        (
            "PRIVATE_KEY",
            re.compile(r"-----BEGIN [A-Z0-9 _\-]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 _\-]*PRIVATE KEY-----", re.DOTALL),
            "[REDACTED_PRIVATE_KEY]",
        ),
        # 3. Database connection strings with credentials
        (
            "DB_CREDENTIALS",
            re.compile(r"(?:postgres|postgresql|mysql|mongodb|redis):\/\/[a-zA-Z0-9_\-\.]+:[^@\s]+@[^\s\"']+"),
            "[REDACTED_DATABASE_URL]",
        ),
        # 4. Specific Provider API keys
        (
            "API_KEY_ANTHROPIC",
            re.compile(r"sk-ant-[a-zA-Z0-9_\-]{24,}"),
            "[REDACTED_ANTHROPIC_KEY]",
        ),
        (
            "API_KEY_OPENAI",
            re.compile(r"sk-(?!ant-)[a-zA-Z0-9_\-]{24,}"),
            "[REDACTED_OPENAI_KEY]",
        ),
        (
            "API_KEY_GOOGLE",
            re.compile(r"(?:AIza[0-9A-Za-z_\-]{30,}|AQ\.[0-9A-Za-z_\-]{30,})"),
            "[REDACTED_GOOGLE_KEY]",
        ),
        (
            "API_KEY_AWS",
            re.compile(r"AKIA[0-9A-Z]{16}"),
            "[REDACTED_AWS_KEY]",
        ),
        # 5. Bearer and Authorization tokens
        (
            "BEARER_TOKEN",
            re.compile(r"Bearer\s+[a-zA-Z0-9_\.\-]{20,}", re.IGNORECASE),
            "Bearer [REDACTED_TOKEN]",
        ),
        # 6. Authorization nonces
        (
            "AUTH_NONCE",
            re.compile(r"nonce-[a-zA-Z0-9_\-]{16,}", re.IGNORECASE),
            "nonce-[REDACTED_NONCE]",
        ),
        # 7. Key-value secrets (password, secret, api_key) - exclude square brackets to avoid re-redacting markers
        (
            "PASSWORD_SECRET",
            re.compile(r'(?i)(password|passwd|secret|api_key|access_token|private_key)\s*[:=]\s*["\']?([^"\'\s,}{\[\]]{6,})["\']?'),
            r'\1: "[REDACTED_SECRET]"',
        ),
        # 8. Payment card numbers (basic Luhn-like sequence)
        (
            "CREDIT_CARD",
            re.compile(r"\b(?:\d{4}[ -]?){3}\d{4}\b"),
            "[REDACTED_PAYMENT_CARD]",
        ),
    ]

    def sanitize_text(self, text: str) -> tuple[str, SanitizationMetadata]:
        """Redact sensitive patterns from arbitrary text while recording categories."""
        if not text:
            return text, SanitizationMetadata()

        sanitized = text
        categories: list[str] = []
        total_redactions = 0

        for category, pattern, replacement in self.PATTERNS:
            matches = list(pattern.finditer(sanitized))
            if matches:
                total_redactions += len(matches)
                categories.append(category)
                sanitized = pattern.sub(replacement, sanitized)

        metadata = SanitizationMetadata(
            is_sanitized=total_redactions > 0,
            redacted_count=total_redactions,
            redacted_categories=categories,
        )
        return sanitized, metadata

    def sanitize_structure(self, data: Any) -> tuple[Any, SanitizationMetadata]:
        """Recursively redact sensitive patterns in dictionaries, lists, and primitives."""
        combined_categories: list[str] = []
        total_count = 0

        def _walk(obj: Any) -> Any:
            nonlocal total_count, combined_categories
            if isinstance(obj, str):
                s_text, meta = self.sanitize_text(obj)
                total_count += meta.redacted_count
                combined_categories.extend(meta.redacted_categories)
                return s_text
            elif isinstance(obj, dict):
                cleaned_dict = {}
                for k, v in obj.items():
                    # Check if the key itself indicates high sensitivity
                    k_lower = k.lower()
                    if any(s in k_lower for s in ("password", "secret", "private_key", "token_encryption")):
                        total_count += 1
                        combined_categories.append("SENSITIVE_KEY")
                        cleaned_dict[k] = "[REDACTED_FIELD]"
                    else:
                        cleaned_dict[k] = _walk(v)
                return cleaned_dict
            elif isinstance(obj, list):
                return [_walk(item) for item in obj]
            return obj

        cleaned_data = _walk(data)
        metadata = SanitizationMetadata(
            is_sanitized=total_count > 0,
            redacted_count=total_count,
            redacted_categories=combined_categories,
        )
        return cleaned_data, metadata


# Global singleton instance
prompt_sanitizer = PromptSanitizer()

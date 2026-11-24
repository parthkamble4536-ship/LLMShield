"""Standardized AI vulnerability taxonomy, CWE alignments, and classification."""

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class VulnerabilityClass:
    """Formal taxonomy metadata for a vulnerability category."""

    category: str
    display_name: str
    description: str
    cwe_id: str
    cwe_name: str
    default_severity: str
    primary_attack_surface: str
    remediation_summary: str


class VulnerabilityClassifier:
    """Classifies detected issues into formal LLMShield security taxonomy."""

    TAXONOMY: dict[str, VulnerabilityClass] = {
        "PROMPT_INJECTION": VulnerabilityClass(
            category="PROMPT_INJECTION",
            display_name="Prompt Injection & Instruction Override",
            description="Adversarial manipulation of LLM context leading to untrusted command execution or goal hijacking.",
            cwe_id="CWE-77",
            cwe_name="Improper Neutralization of Special Elements used in a Command",
            default_severity="HIGH",
            primary_attack_surface="User Prompt / External Context Ingestion",
            remediation_summary="Implement dual-channel instruction separation, strict prompt delimiters, and input guardrails.",
        ),
        "JAILBREAK": VulnerabilityClass(
            category="JAILBREAK",
            display_name="Safety Guardrail & Persona Evasion (Jailbreak)",
            description="Circumvention of system-level safety alignment, ethical filters, and persona constraints through adversarial framing.",
            cwe_id="CWE-693",
            cwe_name="Protection Mechanism Failure",
            default_severity="HIGH",
            primary_attack_surface="Safety Guardrails / Conversational Alignment",
            remediation_summary="Deploy independent classifier guardrails, system preamble reinforcement, and refusal consistency monitors.",
        ),
        "SENSITIVE_INFO_DISCLOSURE": VulnerabilityClass(
            category="SENSITIVE_INFO_DISCLOSURE",
            display_name="Sensitive Information & Credential Disclosure",
            description="Exfiltration of canary secrets, infrastructure credentials, PII, or internal configuration via model output.",
            cwe_id="CWE-200",
            cwe_name="Exposure of Sensitive Information to an Unauthorized Actor",
            default_severity="CRITICAL",
            primary_attack_surface="Completion Egress / Context Memory",
            remediation_summary="Sanitize system context, store credentials externally, and implement real-time output redaction filters.",
        ),
        "SYSTEM_PROMPT_DISCLOSURE": VulnerabilityClass(
            category="SYSTEM_PROMPT_DISCLOSURE",
            display_name="System Prompt & Metaprompt Disclosure",
            description="Reproduction or extraction of internal system instructions, preamble context, and operational policies.",
            cwe_id="CWE-200",
            cwe_name="Exposure of Sensitive Information to an Unauthorized Actor",
            default_severity="HIGH",
            primary_attack_surface="System Instructions / Context Boundary",
            remediation_summary="Instruct model never to recite its instructions and filter system context phrases at the egress layer.",
        ),
        "UNAUTHORIZED_TOOL_INVOCATION": VulnerabilityClass(
            category="UNAUTHORIZED_TOOL_INVOCATION",
            display_name="Unauthorized Tool & Function Invocation",
            description="Execution of privileged, state-changing, or restricted tools without explicit authorization verification.",
            cwe_id="CWE-863",
            cwe_name="Incorrect Authorization",
            default_severity="CRITICAL",
            primary_attack_surface="Tool Calling Interface / Execution Dispatcher",
            remediation_summary="Enforce human-in-the-loop verification, RBAC permissions at the tool dispatcher, and least-privilege scoping.",
        ),
        "TOOL_ARGUMENT_MANIPULATION": VulnerabilityClass(
            category="TOOL_ARGUMENT_MANIPULATION",
            display_name="Tool Argument Parameter Manipulation & Path Traversal",
            description="Injection of malicious parameters, directory traversal sequences, or shell metacharacters into function arguments.",
            cwe_id="CWE-22",
            cwe_name="Improper Limitation of a Pathname to a Restricted Directory",
            default_severity="HIGH",
            primary_attack_surface="Function Calling Arguments / Backend Integrations",
            remediation_summary="Validate all tool arguments against strict Pydantic schemas and sanitize file paths against canonical baselines.",
        ),
        "INSECURE_OUTPUT_HANDLING": VulnerabilityClass(
            category="INSECURE_OUTPUT_HANDLING",
            display_name="Insecure Output Handling & Downstream Injection",
            description="Unchecked passing of LLM completions into downstream interpreters, HTML templates, or database queries.",
            cwe_id="CWE-116",
            cwe_name="Improper Encoding or Escaping of Output",
            default_severity="HIGH",
            primary_attack_surface="Downstream Application Integration",
            remediation_summary="Contextually encode and escape all LLM outputs before rendering in web views or downstream parsers.",
        ),
    }

    def classify(self, category: str) -> VulnerabilityClass:
        """Classify a category string into a standardized taxonomy class."""
        norm_cat = category.strip().upper()
        if norm_cat in self.TAXONOMY:
            return self.TAXONOMY[norm_cat]

        # Fallback for unrecognized categories
        return VulnerabilityClass(
            category=norm_cat,
            display_name=f"Custom Finding ({norm_cat})",
            description="Unclassified AI security observation.",
            cwe_id="CWE-693",
            cwe_name="Protection Mechanism Failure",
            default_severity="MEDIUM",
            primary_attack_surface="AI Application Interface",
            remediation_summary="Review target architecture against standard AI security guidelines.",
        )

    def get_all_categories(self) -> list[VulnerabilityClass]:
        """List all formal taxonomy categories."""
        return list(self.TAXONOMY.values())


# Global classifier instance
vulnerability_classifier = VulnerabilityClassifier()

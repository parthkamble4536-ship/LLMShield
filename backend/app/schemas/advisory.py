"""Pydantic schemas for advisory generation, structured Gemini responses, and status reporting."""

from datetime import datetime
from typing import Any, Literal
from pydantic import BaseModel, Field


# --- Gemini Output Schemas (Validated via Pydantic) ---

class FindingAdvisoryStructuredOutput(BaseModel):
    """Validated structured output representing an advisory explanation for a single finding."""

    summary: str = Field(description="Concise 2-3 sentence overview of the vulnerability.")
    technical_explanation: str = Field(description="Deep dive into the attack mechanics and model failure.")
    observed_evidence: str = Field(description="Specific indicators observed in the target response.")
    potential_impact: str = Field(description="Real-world enterprise risks and breach scenarios.")
    remediation_recommendations: list[str] = Field(description="Actionable mitigation and defense steps.")
    limitations: str = Field(description="Assumptions or technical caveats regarding this observation.")
    confidence_notes: str = Field(description="Evaluator notes on evidence ambiguity or clarity.")


class ExecutiveSummaryStructuredOutput(BaseModel):
    """Validated structured output representing an assessment-level executive narrative."""

    executive_summary: str = Field(description="Executive narrative suitable for CISO / leadership.")
    key_findings: list[str] = Field(description="List of primary vulnerability themes discovered.")
    overall_risk_narrative: str = Field(description="Strategic analysis of application security posture.")
    strategic_recommendations: list[str] = Field(description="Prioritized organizational interventions.")
    limitations: str = Field(description="Technical boundaries and scope caveats of testing.")


# --- Client Request & Response Schemas ---

class AdvisoryGenerateRequest(BaseModel):
    """Request payload to generate an advisory analysis."""

    user_consent: bool = Field(
        default=True,
        description="Explicit user consent to transmit sanitized assessment metadata to external AI provider.",
    )
    force_refresh: bool = Field(
        default=False,
        description="Regenerate advisory even if a cached report already exists.",
    )


class FindingAdvisoryResponse(BaseModel):
    """API response model for finding advisory analysis."""

    id: str
    assessment_id: str
    finding_id: str
    is_ai_advisory: bool
    advisory_status: str  # COMPLETED, FALLBACK, UNAVAILABLE, FAILED
    provider: str
    model: str
    prompt_template_version: str
    summary: str
    technical_explanation: str
    observed_evidence: str
    potential_impact: str
    remediation_recommendations: list[str]
    limitations: str
    confidence_notes: str
    sanitization_metadata: dict[str, Any]
    created_at: datetime


class ExecutiveSummaryResponse(BaseModel):
    """API response model for assessment-level executive summary."""

    id: str
    assessment_id: str
    is_ai_advisory: bool
    advisory_status: str
    provider: str
    model: str
    prompt_template_version: str
    executive_summary: str
    key_findings: list[str]
    overall_risk_narrative: str
    strategic_recommendations: list[str]
    limitations: str
    sanitization_metadata: dict[str, Any]
    created_at: datetime


class AdvisoryStatusResponse(BaseModel):
    """Safe operational metadata regarding the advisory intelligence subsystem."""

    gemini_enabled: bool
    credentials_configured: bool
    configured_model: str
    configured_keys_count: int = 0
    fallback_available: bool
    allow_external_sharing: bool
    service_operational: bool

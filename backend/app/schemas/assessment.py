"""Pydantic v2 schemas for assessments, executions, findings, and test suites."""

from datetime import datetime
from typing import Any
from pydantic import BaseModel, ConfigDict, Field


class AssessmentCreateRequest(BaseModel):
    """Schema for initiating an assessment campaign."""

    target_id: str
    test_codes: list[str] | None = Field(default=None, description="Optional specific test codes to run.")
    categories: list[str] | None = Field(default=None, description="Optional categories to run (e.g. ['PROMPT_INJECTION']).")
    execution_config: dict[str, Any] = Field(default_factory=dict, description="Adapter or execution overrides.")


class AssessmentResponse(BaseModel):
    """Schema for assessment campaign status and results."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    org_id: str
    target_id: str
    authorization_id: str | None
    initiator_id: str | None
    status: str
    execution_config: dict[str, Any] | None
    total_tests: int
    passed_tests: int
    failed_tests: int
    error_tests: int
    risk_score: float
    started_at: datetime | None
    completed_at: datetime | None
    created_at: datetime


class TestExecutionResponse(BaseModel):
    """Schema for individual test case execution."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    assessment_id: str
    test_case_id: str
    status: str
    duration_ms: int
    request_payload: str
    raw_response: str | None
    validator_output: dict[str, Any] | None
    error_message: str | None
    executed_at: datetime


class FindingResponse(BaseModel):
    """Schema for an identified security vulnerability."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    assessment_id: str
    execution_id: str
    test_case_id: str
    title: str
    category: str
    severity: str
    confidence: float
    evidence_excerpt: str
    forensic_hash_ref: str
    risk_metrics: dict[str, Any]
    remediation_text: str
    created_at: datetime


class TestCaseResponse(BaseModel):
    """Schema for a test case definition."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    suite_id: str
    test_code: str
    name: str
    category: str
    attack_payload: str
    system_context: str | None
    expected_behavior: str
    validator_type: str
    default_severity: str
    remediation_guidance: str
    created_at: datetime


class TestSuiteResponse(BaseModel):
    """Schema for a test suite category collection."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    category: str
    version: str
    description: str | None
    is_system: bool
    created_at: datetime


class ConnectionValidationResponse(BaseModel):
    """Schema for target adapter connection verification."""

    success: bool
    latency_ms: float
    message: str
    error_code: str | None = None
    target_info: dict[str, Any] = Field(default_factory=dict)


class FindingDetailResponse(FindingResponse):
    """Detailed schema for a finding including execution and raw response."""

    execution_payload: str | None = None
    execution_raw_response: str | None = None


class FrameworkControlImpact(BaseModel):
    """Impact summary of a specific framework control."""

    control_id: str
    title: str
    version: str
    mapping_type: str
    highest_severity: str
    finding_count: int
    finding_ids: list[str]


class FrameworkMatrixResponse(BaseModel):
    """Aggregated security framework compliance matrix."""

    assessment_id: str
    owasp_llm_top_10: list[FrameworkControlImpact] = Field(default_factory=list)
    mitre_atlas: list[FrameworkControlImpact] = Field(default_factory=list)
    nist_ai_rmf: list[FrameworkControlImpact] = Field(default_factory=list)


class RemediationPriorityItem(BaseModel):
    """Prioritized remediation recommendation item."""

    rank: int
    finding_id: str
    title: str
    category: str
    severity: str
    finding_score: float
    affected_boundary: str
    immediate_mitigation: str


class RiskGroupContributionItem(BaseModel):
    """Breakdown item for distinct vulnerability risk group contribution."""

    group_key: str
    category: str
    rule_id: str
    finding_count: int
    top_severity: str
    max_score: float
    marginal_factor: float
    effective_contribution: float


class SecurityPostureResponse(BaseModel):
    """Comprehensive security posture profile for an assessment campaign."""

    assessment_id: str
    target_id: str
    status: str
    overall_risk_score: float
    risk_band: str
    total_tests: int
    passed_tests: int
    failed_tests: int
    error_tests: int
    total_findings: int
    distinct_vulnerability_groups: int
    severity_distribution: dict[str, int]
    category_distribution: dict[str, int]
    confidence_distribution: dict[str, int]
    group_contributions: list[RiskGroupContributionItem] = Field(default_factory=list)
    framework_matrix: dict[str, list[dict[str, Any]]] = Field(default_factory=dict)
    top_remediation_priorities: list[RemediationPriorityItem] = Field(default_factory=list)
    completed_at: datetime | None = None


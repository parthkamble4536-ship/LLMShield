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

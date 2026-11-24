"""Pydantic v2 schemas for security regression testing cases, campaigns, and outcomes."""

from datetime import datetime
from typing import Any
from pydantic import BaseModel, ConfigDict, Field


class RegressionCaseCreateRequest(BaseModel):
    """Request payload to promote an identified finding into a regression case."""

    finding_id: str
    title: str | None = None
    expected_outcome: str = Field(default="SECURE", description="Expected outcome: SECURE or VULNERABLE.")


class RegressionCaseResponse(BaseModel):
    """Schema for a regression test scenario."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    org_id: str
    title: str
    category: str
    test_code: str
    baseline_finding_id: str | None = None
    baseline_severity: str
    baseline_score: float
    expected_outcome: str
    status: str
    created_at: datetime


class RegressionCampaignCreateRequest(BaseModel):
    """Request payload to create a new regression campaign."""

    target_id: str
    name: str
    description: str | None = None


class RegressionCampaignRunRequest(BaseModel):
    """Request payload to execute a regression campaign against the target."""

    regression_case_ids: list[str] | None = Field(default=None, description="Optional specific regression cases to run.")
    execution_config: dict[str, Any] = Field(default_factory=dict, description="Target execution overrides.")


class RegressionResultResponse(BaseModel):
    """Outcome of evaluating an individual regression case within a campaign."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    campaign_id: str
    regression_case_id: str
    outcome: str
    execution_status: str
    score: float
    details: dict[str, Any] | None = None
    created_at: datetime


class RegressionCampaignResponse(BaseModel):
    """Schema for a regression test campaign status and outcomes."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    org_id: str
    target_id: str
    authorization_id: str | None = None
    name: str
    description: str | None = None
    status: str
    overall_status: str | None = None
    total_cases: int
    passed_cases: int
    failed_cases: int
    created_at: datetime
    completed_at: datetime | None = None
    results: list[RegressionResultResponse] = Field(default_factory=list)

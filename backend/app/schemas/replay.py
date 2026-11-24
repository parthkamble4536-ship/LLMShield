"""Pydantic v2 schemas for offline forensic replay and authorized live retests."""

from datetime import datetime
from typing import Any
from pydantic import BaseModel, ConfigDict, Field


class OfflineReplayRequest(BaseModel):
    """Request payload to initiate offline forensic replay."""

    test_case_ids: list[str] | None = Field(default=None, description="Optional specific test case IDs to replay.")
    rule_version_override: str | None = Field(default=None, description="Optional specific rule version to evaluate.")


class LiveRetestRequest(BaseModel):
    """Request payload to initiate authorized live retest against target."""

    test_case_ids: list[str] | None = Field(default=None, description="Optional specific test case IDs to retest.")


class ReplayComparisonResponse(BaseModel):
    """Differential comparison between historical baseline and replayed outcome."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    replay_session_id: str
    test_case_id: str
    baseline_execution_id: str | None = None
    baseline_status: str
    replayed_status: str
    baseline_severity: str | None = None
    replayed_severity: str | None = None
    baseline_score: float
    replayed_score: float
    outcome: str
    rule_id: str | None = None
    attempts: int
    conditions: dict[str, Any] | None = None
    evidence_excerpt: str | None = None
    notes: str | None = None
    created_at: datetime


class ReplaySessionResponse(BaseModel):
    """Schema for an attack replay session status and outcome summary."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    assessment_id: str
    org_id: str
    initiator_id: str | None = None
    mode: str
    status: str
    authorization_id: str | None = None
    rule_version_override: str | None = None
    total_replayed: int
    persisting_count: int
    resolved_count: int
    regression_count: int
    comparison_summary: dict[str, Any] | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    created_at: datetime

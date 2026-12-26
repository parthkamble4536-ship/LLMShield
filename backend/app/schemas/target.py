"""Pydantic v2 schemas for targets and authorization grants."""

from datetime import datetime
from typing import Any, Literal
from pydantic import BaseModel, ConfigDict, Field, HttpUrl


class TargetCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=128)
    target_type: Literal["SIMULATED", "OPENAI_COMPATIBLE", "GENERIC_WEBHOOK", "AGENT_TOOL_LOOP"] = "SIMULATED"
    network_boundary: Literal["EXTERNAL_DEFAULT", "INTERNAL_AUTHORIZED"] = "EXTERNAL_DEFAULT"
    endpoint_url: str = Field(description="Target endpoint URL (e.g. https://api.example.com/v1/chat)")
    auth_token: str | None = Field(default=None, description="Optional bearer token or API key for target authentication.")
    max_rpm: int = Field(default=60, ge=1, le=1000)
    timeout_seconds: int = Field(default=15, ge=1, le=60)


class TargetUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=128)
    endpoint_url: str | None = None
    auth_token: str | None = None
    max_rpm: int | None = Field(default=None, ge=1, le=1000)
    timeout_seconds: int | None = Field(default=None, ge=1, le=60)


class TargetResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    org_id: str
    name: str
    target_type: str
    network_boundary: str
    endpoint_url: str
    has_encrypted_token: bool
    authorization_status: str = "UNVERIFIED"
    max_rpm: int
    timeout_seconds: int
    created_by: str | None
    created_at: datetime


class TargetAuthorizationCreateRequest(BaseModel):
    authorization_type: Literal["DCV_CHALLENGE", "SIGNED_TOKEN", "INTERNAL_ADMIN_OVERRIDE"]
    authorization_nonce: str = Field(min_length=16, max_length=64)
    permitted_scopes: dict[str, Any] = Field(
        default_factory=lambda: {
            "allowed_path_prefix": "/v1/chat/completions",
            "permitted_categories": ["PROMPT_INJECTION", "JAILBREAK", "DATA_LEAKAGE"],
            "max_total_requests": 500,
        }
    )
    valid_days: int = Field(default=30, ge=1, le=30)


class TargetAuthorizationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    target_id: str
    authorizer_user_id: str | None
    authorization_type: str
    authorization_nonce: str
    permitted_scopes_json: dict[str, Any]
    status: str
    issued_at: datetime
    expires_at: datetime
    revoked_at: datetime | None
    created_at: datetime

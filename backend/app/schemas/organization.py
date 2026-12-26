"""Pydantic v2 schemas for organizations, roles, and memberships."""

from datetime import datetime
from pydantic import BaseModel, ConfigDict, Field


class OrganizationCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=128)
    slug: str = Field(min_length=2, max_length=64, pattern=r"^[a-z0-9\-]+$")


class OrganizationUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=128)
    slug: str | None = Field(default=None, min_length=2, max_length=64, pattern=r"^[a-z0-9\-]+$")


class OrganizationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    slug: str
    is_active: bool
    created_at: datetime


class MembershipCreateRequest(BaseModel):
    user_id: str
    role_name: str = Field(default="OPERATOR")


class MembershipResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    org_id: str
    user_id: str
    role_id: str
    role_name: str | None = None
    username: str | None = None
    email: str | None = None
    created_at: datetime

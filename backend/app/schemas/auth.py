"""Pydantic v2 schemas for authentication and user accounts."""

from datetime import datetime
from pydantic import BaseModel, ConfigDict, EmailStr, Field, model_validator


class UserRegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_\-\.]+$")
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class UserLoginRequest(BaseModel):
    username_or_email: str | None = None
    email: str | None = None
    password: str = Field(min_length=1, max_length=128)

    @model_validator(mode="before")
    @classmethod
    def resolve_identifier(cls, data: dict) -> dict:
        if isinstance(data, dict):
            identifier = data.get("username_or_email") or data.get("email")
            if not identifier:
                raise ValueError("Either username_or_email or email must be provided.")
            data["username_or_email"] = identifier
        return data


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    username: str
    email: str
    is_active: bool
    created_at: datetime
    role: str | None = None
    default_org_id: str | None = None


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "Bearer"
    expires_in: int
    user: UserResponse | None = None

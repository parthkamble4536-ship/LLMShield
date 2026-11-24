"""Authentication API endpoints for user registration, login, and profile."""

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from backend.app.api.deps import get_current_user, get_db
from backend.app.core.config import settings
from backend.app.db.models.tenant import User
from backend.app.schemas.auth import (
    TokenResponse,
    UserLoginRequest,
    UserRegisterRequest,
    UserResponse,
)
from backend.app.services.auth_service import authenticate_user, register_user

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user account",
)
def register(
    payload: UserRegisterRequest,
    session: Session = Depends(get_db),
) -> UserResponse:
    """Register a new user account with Argon2id password hashing."""
    user = register_user(
        session=session,
        username=payload.username,
        email=payload.email,
        password=payload.password,
    )
    session.commit()
    return UserResponse.model_validate(user)


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Authenticate user and obtain JWT access token",
)
def login(
    payload: UserLoginRequest,
    session: Session = Depends(get_db),
) -> TokenResponse:
    """Authenticate with username/email and password, returning a signed JWT access token."""
    user, token = authenticate_user(
        session=session,
        username_or_email=payload.username_or_email,
        password=payload.password,
    )
    return TokenResponse(
        access_token=token,
        token_type="bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


@router.get(
    "/me",
    response_model=UserResponse,
    summary="Retrieve current authenticated user profile",
)
def get_current_user_profile(
    current_user: User = Depends(get_current_user),
) -> UserResponse:
    """Return the profile of the currently authenticated user."""
    return UserResponse.model_validate(current_user)

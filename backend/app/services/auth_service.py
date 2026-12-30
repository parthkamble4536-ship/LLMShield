"""Authentication service for user registration and login."""

from sqlalchemy.orm import Session
from sqlalchemy import or_
from backend.app.db.models.tenant import User
from backend.app.core.security import hash_password, verify_password, create_access_token
from backend.app.core.exceptions import AuthenticationFailedError, LLMShieldError


def register_user(session: Session, username: str, email: str, password: str) -> User:
    """Register a new user account with Argon2id password hash."""
    # Check if username or email already exists
    existing = session.query(User).filter(or_(User.username == username, User.email == email)).first()
    if existing:
        if existing.username == username:
            raise LLMShieldError("Username is already taken.", extra={"field": "username"})
        raise LLMShieldError("Email is already registered.", extra={"field": "email"})

    user = User(
        username=username,
        email=email,
        password_hash=hash_password(password),
        is_active=True,
    )
    session.add(user)
    session.flush()
    return user


def authenticate_user(session: Session, username_or_email: str, password: str) -> tuple[User, str]:
    """Authenticate user credentials and return (User, JWT access_token)."""
    user = session.query(User).filter(
        or_(User.username == username_or_email, User.email == username_or_email)
    ).first()

    if not user or not verify_password(password, user.password_hash):
        raise AuthenticationFailedError("Invalid username or password.", extra={"code": "INVALID_CREDENTIALS"})

    if not user.is_active:
        raise AuthenticationFailedError("User account is inactive.", extra={"code": "ACCOUNT_INACTIVE"})

    token = create_access_token(
        subject=user.id,
        claims={"username": user.username, "email": user.email},
    )
    return user, token

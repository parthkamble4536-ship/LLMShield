"""Security utilities: Argon2id password hashing, JWT handling, and AES token encryption."""

from datetime import datetime, timezone, timedelta
from typing import Any
import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError
from cryptography.fernet import Fernet
from backend.app.core.config import settings
from backend.app.core.exceptions import LLMShieldError

# Argon2id password hasher (RFC 9106 recommended parameters)
_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # 64 MB
    parallelism=4,
    hash_len=32,
    salt_len=16,
)


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _hasher.hash(password)


def verify_password(password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against an Argon2id hash."""
    try:
        return _hasher.verify(hashed_password, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def create_access_token(
    subject: str,
    claims: dict[str, Any] | None = None,
    expires_delta: timedelta | None = None,
) -> str:
    """Create a cryptographically signed JWT access token."""
    now = datetime.now(timezone.utc)
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)

    payload: dict[str, Any] = {
        "sub": subject,
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
        "iss": "LLMSHIELD_AUTH",
    }
    if claims:
        payload.update(claims)

    return jwt.encode(payload, settings.SECRET_KEY, algorithm="HS256")


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode and validate a JWT access token.

    Raises:
        LLMShieldError: If the token is invalid, expired, or tampered with.
    """
    try:
        payload = jwt.decode(
            token,
            settings.SECRET_KEY,
            algorithms=["HS256"],
            issuer="LLMSHIELD_AUTH",
            options={"require": ["sub", "exp", "iat"]},
        )
        return payload
    except jwt.ExpiredSignatureError as e:
        raise LLMShieldError("Authentication token has expired.", extra={"code": "TOKEN_EXPIRED"}) from e
    except jwt.PyJWTError as e:
        raise LLMShieldError("Invalid authentication token.", extra={"code": "TOKEN_INVALID"}) from e


def _get_or_create_fernet_key() -> bytes:
    """Get or derive a 32-byte url-safe base64 key for Fernet symmetric encryption."""
    if settings.TOKEN_ENCRYPTION_KEY:
        return settings.TOKEN_ENCRYPTION_KEY.encode("utf-8")
    # Derive deterministic key from SECRET_KEY if not explicitly set
    import hashlib
    import base64
    derived = hashlib.sha256(settings.SECRET_KEY.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(derived)


def encrypt_target_credential(plaintext: str) -> str:
    """Encrypt sensitive target API tokens or secrets using AES-256 (Fernet) at rest."""
    if not plaintext:
        return ""
    key = _get_or_create_fernet_key()
    f = Fernet(key)
    encrypted = f.encrypt(plaintext.encode("utf-8"))
    return encrypted.decode("utf-8")


def decrypt_target_credential(ciphertext: str) -> str:
    """Decrypt sensitive target API tokens or secrets at rest."""
    if not ciphertext:
        return ""
    key = _get_or_create_fernet_key()
    f = Fernet(key)
    try:
        decrypted = f.decrypt(ciphertext.encode("utf-8"))
        return decrypted.decode("utf-8")
    except Exception as e:
        raise LLMShieldError("Failed to decrypt target credential.") from e

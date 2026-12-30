"""Security utilities: Argon2id password hashing, JWT handling, and AES-256-GCM credential encryption."""

import base64
from datetime import datetime, timezone, timedelta
import hashlib
import os
from typing import Any
import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from backend.app.core.config import settings
from backend.app.core.exceptions import LLMShieldError

_AES256_PREFIX = "aes256gcm:v1:"
_AES256_AAD = b"llmshield-target-credential-v1"
_AES256_HKDF_SALT = b"llmshield-token-key-salt-v1"
_AES256_HKDF_INFO = b"llmshield-aes256-gcm-v1"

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
    """Get or derive a 32-byte url-safe base64 key for legacy Fernet decryption."""
    if settings.TOKEN_ENCRYPTION_KEY:
        return settings.TOKEN_ENCRYPTION_KEY.encode("utf-8")
    # Derive deterministic legacy key from SECRET_KEY if not explicitly set
    derived = hashlib.sha256(settings.SECRET_KEY.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(derived)


def _get_aes256_key() -> bytes:
    """Derive a 32-byte (256-bit) key for AES-256-GCM authenticated encryption."""
    raw_setting = (settings.TOKEN_ENCRYPTION_KEY or "").strip()
    if raw_setting:
        try:
            padded = raw_setting + "=" * (-len(raw_setting) % 4)
            decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
            if len(decoded) == 32:
                return decoded
        except Exception:
            pass
        ikm = raw_setting.encode("utf-8")
    else:
        ikm = settings.SECRET_KEY.encode("utf-8")

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_AES256_HKDF_SALT,
        info=_AES256_HKDF_INFO,
    ).derive(ikm)


def is_legacy_credential_ciphertext(ciphertext: str | None) -> bool:
    """Return True if a non-empty encrypted credential uses the legacy Fernet envelope."""
    return bool(ciphertext) and not ciphertext.startswith(_AES256_PREFIX)


def encrypt_target_credential(plaintext: str) -> str:
    """Encrypt sensitive target API tokens or secrets using AES-256-GCM at rest."""
    if not plaintext:
        return ""
    key = _get_aes256_key()
    nonce = os.urandom(12)  # 96-bit NIST-recommended GCM IV
    ciphertext_and_tag = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), _AES256_AAD)
    payload = base64.urlsafe_b64encode(nonce + ciphertext_and_tag).decode("ascii")
    return f"{_AES256_PREFIX}{payload}"


def decrypt_target_credential(ciphertext: str) -> str:
    """Decrypt target credentials stored with AES-256-GCM or legacy Fernet format."""
    if not ciphertext:
        return ""

    if ciphertext.startswith(_AES256_PREFIX):
        try:
            encoded = ciphertext[len(_AES256_PREFIX):]
            raw = base64.urlsafe_b64decode(encoded.encode("ascii"))
            if len(raw) < 28:  # 12-byte nonce + minimum 16-byte GCM tag
                raise ValueError("Truncated AES-256-GCM payload")
            nonce, encrypted_bytes = raw[:12], raw[12:]
            plaintext = AESGCM(_get_aes256_key()).decrypt(nonce, encrypted_bytes, _AES256_AAD)
            return plaintext.decode("utf-8")
        except Exception as e:
            raise LLMShieldError("Failed to decrypt target credential.") from e

    # Backward-compatible decryption for legacy Fernet (AES-128-CBC + HMAC-SHA256) tokens
    key = _get_or_create_fernet_key()
    f = Fernet(key)
    try:
        decrypted = f.decrypt(ciphertext.encode("utf-8"))
        return decrypted.decode("utf-8")
    except Exception as e:
        raise LLMShieldError("Failed to decrypt target credential.") from e

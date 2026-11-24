"""Cryptographic primitives: Ed25519 asymmetric signatures and HMAC authentication.

Provides:
- Ed25519 key generation, secure storage (0600 perms), and loading.
- Checkpoint signing and public key verification.
- HMAC-SHA256 for internal symmetric tokens (DCV challenge tokens, CSRF tokens).
"""

import hmac
import hashlib
import os
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature
from backend.app.core.exceptions import KeyManagementError


def generate_ed25519_keypair() -> tuple[ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey]:
    """Generate a new Ed25519 asymmetric key pair."""
    private_key = ed25519.Ed25519PrivateKey.generate()
    return private_key, private_key.public_key()


def save_private_key(private_key: ed25519.Ed25519PrivateKey, path: Path | str) -> None:
    """Save an Ed25519 private key to disk with strict 0600 permissions."""
    path = Path(path).resolve()
    path.parent.mkdir(parents=True, exist_ok=True)

    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    # Write file
    with open(path, "wb") as f:
        f.write(pem)

    # Restrict permissions on POSIX systems
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass


def load_private_key(path: Path | str) -> ed25519.Ed25519PrivateKey:
    """Load an Ed25519 private key from disk in PKCS8 PEM format."""
    path = Path(path).resolve()
    if not path.exists():
        raise KeyManagementError(f"Signing key file not found at: {path}")

    try:
        with open(path, "rb") as f:
            data = f.read()
        key = serialization.load_pem_private_key(data, password=None)
        if not isinstance(key, ed25519.Ed25519PrivateKey):
            raise KeyManagementError("Loaded key is not an Ed25519 private key.")
        return key
    except Exception as e:
        if isinstance(e, KeyManagementError):
            raise
        raise KeyManagementError(f"Failed to load signing key: {e}") from e


def get_or_create_platform_signing_key(path: Path | str) -> ed25519.Ed25519PrivateKey:
    """Retrieve existing platform signing key or generate a new one if missing."""
    p = Path(path).resolve()
    if p.exists():
        return load_private_key(p)
    key, _ = generate_ed25519_keypair()
    save_private_key(key, p)
    return key


def format_checkpoint_timestamp(dt: object) -> str:
    """Format checkpoint datetime into an unambiguous ISO-8601 UTC string."""
    from datetime import datetime, timezone
    if isinstance(dt, str):
        return dt
    if not isinstance(dt, datetime):
        return str(dt)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat()


def sign_checkpoint(private_key: ed25519.Ed25519PrivateKey, data: bytes) -> str:
    """Sign terminal checkpoint bytes using Ed25519 and return lowercase hex signature."""
    sig = private_key.sign(data)
    return sig.hex()


def verify_checkpoint(public_key: ed25519.Ed25519PublicKey, signature_hex: str, data: bytes) -> bool:
    """Verify an Ed25519 signature against data. Returns True if valid, False otherwise."""
    try:
        sig = bytes.fromhex(signature_hex)
        public_key.verify(sig, data)
        return True
    except (InvalidSignature, ValueError):
        return False


def public_key_to_hex(public_key: ed25519.Ed25519PublicKey) -> str:
    """Serialize an Ed25519 public key to raw 32-byte hex string."""
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return raw.hex()


def hex_to_public_key(public_key_hex: str) -> ed25519.Ed25519PublicKey:
    """Deserialize a raw 32-byte hex string to an Ed25519 public key."""
    try:
        raw = bytes.fromhex(public_key_hex)
        return ed25519.Ed25519PublicKey.from_public_bytes(raw)
    except Exception as e:
        raise KeyManagementError(f"Invalid Ed25519 public key hex: {e}") from e


def compute_hmac_sha256(secret: str | bytes, message: str | bytes) -> str:
    """Compute HMAC-SHA256 for internal token validation (e.g., DCV challenge)."""
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    if isinstance(message, str):
        message = message.encode("utf-8")
    return hmac.new(secret, message, hashlib.sha256).hexdigest()

"""Unit tests for Ed25519 asymmetric cryptography and HMAC primitives."""

import tempfile
import os
import pytest
from backend.app.core.crypto import (
    generate_ed25519_keypair,
    save_private_key,
    load_private_key,
    sign_checkpoint,
    verify_checkpoint,
    public_key_to_hex,
    hex_to_public_key,
    compute_hmac_sha256,
)
from backend.app.core.exceptions import KeyManagementError


def test_ed25519_keypair_generation_and_signing():
    """Verify key generation, checkpoint signing, and public key verification."""
    sk, pk = generate_ed25519_keypair()
    data = b"assessment-terminal-hash-0123456789abcdef"

    sig_hex = sign_checkpoint(sk, data)
    assert len(sig_hex) == 128  # 64 bytes = 128 hex chars

    # Valid verification
    assert verify_checkpoint(pk, sig_hex, data) is True

    # Tampered data verification
    assert verify_checkpoint(pk, sig_hex, b"tampered-terminal-hash") is False

    # Tampered signature verification
    bad_sig_hex = ("0" if sig_hex[0] != "0" else "1") + sig_hex[1:]
    assert verify_checkpoint(pk, bad_sig_hex, data) is False


def test_ed25519_wrong_key_verification():
    """Verify signature fails when verified with a different public key."""
    sk1, pk1 = generate_ed25519_keypair()
    sk2, pk2 = generate_ed25519_keypair()

    data = b"secure-audit-checkpoint"
    sig = sign_checkpoint(sk1, data)

    assert verify_checkpoint(pk1, sig, data) is True
    assert verify_checkpoint(pk2, sig, data) is False


def test_public_key_hex_serialization():
    """Verify public key raw 32-byte hex serialization and deserialization."""
    _, pk = generate_ed25519_keypair()
    pk_hex = public_key_to_hex(pk)
    assert len(pk_hex) == 64  # 32 bytes = 64 hex chars

    loaded_pk = hex_to_public_key(pk_hex)
    assert public_key_to_hex(loaded_pk) == pk_hex


def test_save_and_load_private_key():
    """Verify saving and loading private keys from disk with permission handling."""
    sk, pk = generate_ed25519_keypair()

    with tempfile.NamedTemporaryFile(suffix=".key", delete=False) as f:
        key_path = f.name

    try:
        save_private_key(sk, key_path)
        loaded_sk = load_private_key(key_path)

        data = b"checkpoint-data"
        sig = sign_checkpoint(loaded_sk, data)
        assert verify_checkpoint(pk, sig, data) is True
    finally:
        if os.path.exists(key_path):
            os.unlink(key_path)


def test_load_missing_private_key():
    """Verify error when attempting to load a non-existent key file."""
    with pytest.raises(KeyManagementError):
        load_private_key("/non/existent/path/signing.key")


def test_hmac_sha256_computation():
    """Verify HMAC-SHA256 calculation for internal token authentication."""
    secret = "internal-system-secret"
    message = "tgt-1234:1700000000"
    token = compute_hmac_sha256(secret, message)

    assert len(token) == 64  # SHA-256 hex digest
    assert compute_hmac_sha256(secret, message) == token
    assert compute_hmac_sha256(secret, "different-message") != token

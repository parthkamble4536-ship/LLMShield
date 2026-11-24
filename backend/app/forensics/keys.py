"""Key lifecycle management: Ed25519 platform signing keys, rotation, and public verification."""

from datetime import datetime, timezone
import hashlib
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.core.crypto import (
    generate_ed25519_keypair,
    hex_to_public_key,
    load_private_key,
    public_key_to_hex,
    save_private_key,
)
from backend.app.core.exceptions import KeyManagementError
from backend.app.core.logging import logger
from backend.app.db.models.target import SigningKey


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def compute_key_id(public_key: ed25519.Ed25519PublicKey) -> str:
    """Derive deterministic Key Identifier (KID) as SHA-256 of raw public key hex."""
    pub_hex = public_key_to_hex(public_key)
    return hashlib.sha256(pub_hex.encode("utf-8")).hexdigest()[:32]


class KeyLifecycleManager:
    """Manages Ed25519 signing key generation, secure persistence, rotation, and revocation."""

    def __init__(self, key_path: Path | str | None = None) -> None:
        self.key_path = Path(key_path or settings.SIGNING_KEY_PATH).resolve()

    def get_or_create_active_key(self, session: Session) -> tuple[str, ed25519.Ed25519PrivateKey, str]:
        """Retrieve existing active signing key or initialize a new one."""
        # 1. Load or generate private key file
        if self.key_path.exists():
            private_key = load_private_key(self.key_path)
        else:
            private_key, _ = generate_ed25519_keypair()
            save_private_key(private_key, self.key_path)
            logger.info(f"Generated new platform Ed25519 signing key at: {self.key_path}")

        pub_key = private_key.public_key()
        pub_hex = public_key_to_hex(pub_key)
        key_id = compute_key_id(pub_key)

        # 2. Ensure active key record exists in database
        db_key = session.query(SigningKey).filter_by(key_id=key_id).first()
        if not db_key:
            db_key = SigningKey(
                key_id=key_id,
                algorithm="ED25519",
                public_key_hex=pub_hex,
                status="ACTIVE",
            )
            session.add(db_key)
            session.commit()
            logger.info(f"Registered platform signing key in database: KID={key_id}")

        return key_id, private_key, pub_hex

    def rotate_key(self, session: Session) -> tuple[str, str]:
        """Rotate platform signing key: retire previous active key and generate a fresh key."""
        # 1. Retire existing active keys in DB
        active_keys = session.query(SigningKey).filter_by(status="ACTIVE").all()
        for k in active_keys:
            k.status = "RETIRED"

        # 2. Generate new keypair
        new_private, new_public = generate_ed25519_keypair()
        save_private_key(new_private, self.key_path)

        new_pub_hex = public_key_to_hex(new_public)
        new_kid = compute_key_id(new_public)

        db_new_key = SigningKey(
            key_id=new_kid,
            algorithm="ED25519",
            public_key_hex=new_pub_hex,
            status="ACTIVE",
        )
        session.add(db_new_key)
        session.commit()

        logger.info(f"Rotated signing key. New KID: {new_kid}")
        return new_kid, new_pub_hex

    def revoke_key(self, session: Session, key_id: str) -> None:
        """Mark a signing key as compromised/revoked."""
        key = session.query(SigningKey).filter_by(key_id=key_id).first()
        if not key:
            raise KeyManagementError(f"Signing key with KID '{key_id}' not found.")
        key.status = "REVOKED"
        key.revoked_at = _utcnow()
        session.commit()
        logger.warning(f"Revoked signing key: KID={key_id}")

    def list_public_keys(self, session: Session) -> list[dict[str, str | None]]:
        """List all registered public keys for external independent verification."""
        keys = session.query(SigningKey).order_by(SigningKey.created_at.desc()).all()
        return [
            {
                "key_id": k.key_id,
                "algorithm": k.algorithm,
                "public_key_hex": k.public_key_hex,
                "status": k.status,
                "created_at": k.created_at.isoformat(),
                "revoked_at": k.revoked_at.isoformat() if k.revoked_at else None,
            }
            for k in keys
        ]

    def get_public_key_by_id(self, session: Session, key_id: str) -> ed25519.Ed25519PublicKey | None:
        """Retrieve public key object by KID."""
        key_record = session.query(SigningKey).filter_by(key_id=key_id).first()
        if not key_record:
            return None
        return hex_to_public_key(key_record.public_key_hex)


# Global singleton manager
key_manager = KeyLifecycleManager()

"""Target governance, authorization grants, and signing key models."""

import uuid
from datetime import datetime, timezone
from typing import Any
from sqlalchemy import DateTime, ForeignKey, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship
from backend.app.db.session import Base


def _gen_uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Target(Base):
    """Target AI application endpoint."""

    __tablename__ = "targets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_gen_uuid)
    org_id: Mapped[str] = mapped_column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    target_type: Mapped[str] = mapped_column(String(32), nullable=False, default="SIMULATED")
    network_boundary: Mapped[str] = mapped_column(String(32), nullable=False, default="EXTERNAL_DEFAULT")
    endpoint_url: Mapped[str] = mapped_column(String(512), nullable=False)
    encrypted_auth_token: Mapped[str | None] = mapped_column(Text, nullable=True)
    max_rpm: Mapped[int] = mapped_column(Integer, default=60, nullable=False)
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=15, nullable=False)
    created_by: Mapped[str | None] = mapped_column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    @property
    def has_encrypted_token(self) -> bool:
        """Check whether target has encrypted credentials stored at rest."""
        return bool(self.encrypted_auth_token)

    @property
    def authorization_status(self) -> str:
        """Compute current real authorization grant status for this target."""
        grants = self.authorizations or []
        if not grants:
            return "UNVERIFIED"
        now = datetime.now(timezone.utc)

        def _to_utc(dt: datetime) -> datetime:
            return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)

        if any(g.status == "ACTIVE" and _to_utc(g.expires_at) > now for g in grants):
            return "AUTHORIZED"
        if any(g.status == "REVOKED" for g in grants):
            return "REVOKED"
        if any(g.status == "EXPIRED" or _to_utc(g.expires_at) <= now for g in grants):
            return "EXPIRED"
        return "UNVERIFIED"

    __table_args__ = (
        UniqueConstraint("org_id", "name", name="uq_target_org_name"),
    )

    # Relationships
    organization = relationship("Organization", back_populates="targets")
    authorizations = relationship("TargetAuthorization", back_populates="target", cascade="all, delete-orphan")
    assessments = relationship("Assessment", back_populates="target", cascade="all, delete-orphan")


class TargetAuthorization(Base):
    """Formal audit grant tracking assessment permissions."""

    __tablename__ = "target_authorizations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_gen_uuid)
    target_id: Mapped[str] = mapped_column(String(36), ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True)
    authorizer_user_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    authorization_type: Mapped[str] = mapped_column(String(32), nullable=False)  # DCV_CHALLENGE, SIGNED_TOKEN, INTERNAL_ADMIN_OVERRIDE
    authorization_nonce: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    permitted_scopes_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="ACTIVE", nullable=False, index=True)  # ACTIVE, REVOKED, EXPIRED
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revocation_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    # Relationships
    target = relationship("Target", back_populates="authorizations")


class SigningKey(Base):
    """Platform asymmetric Ed25519 public key metadata registry."""

    __tablename__ = "signing_keys"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_gen_uuid)
    key_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    algorithm: Mapped[str] = mapped_column(String(32), default="ED25519", nullable=False)
    public_key_hex: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="ACTIVE", nullable=False, index=True)  # ACTIVE, RETIRED, REVOKED
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

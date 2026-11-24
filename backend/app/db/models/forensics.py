"""Database models for forensic checkpoints and evidence integrity."""

from datetime import datetime, timezone
import uuid
from typing import Any
from sqlalchemy import DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.db.session import Base


def _gen_uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ForensicCheckpoint(Base):
    """Ed25519-signed terminal checkpoint sealing an assessment forensic event chain."""

    __tablename__ = "forensic_checkpoints"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_gen_uuid)
    assessment_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    total_events: Mapped[int] = mapped_column(Integer, nullable=False)
    first_sequence: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    final_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    ledger_schema_version: Mapped[str] = mapped_column(String(16), default="1.0.0", nullable=False)
    signing_key_id: Mapped[str] = mapped_column(String(64), nullable=False)
    ed25519_signature: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    # Relationships
    assessment = relationship("Assessment", backref="checkpoints")

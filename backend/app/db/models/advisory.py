"""Database models for Gemini advisory intelligence reports and executive narratives."""

from datetime import datetime, timezone
import uuid
from typing import Any
from sqlalchemy import Boolean, DateTime, ForeignKey, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.db.session import Base


def _gen_uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class AdvisoryReport(Base):
    """AI advisory explanation or assessment executive summary."""

    __tablename__ = "advisory_reports"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_gen_uuid)
    org_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    assessment_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    finding_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="SET NULL"), nullable=True, index=True
    )
    advisory_type: Mapped[str] = mapped_column(
        String(32), nullable=False, index=True
    )  # FINDING_ANALYSIS, EXECUTIVE_SUMMARY
    is_ai_advisory: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    advisory_status: Mapped[str] = mapped_column(
        String(32), default="COMPLETED", nullable=False, index=True
    )  # COMPLETED, FALLBACK, UNAVAILABLE, FAILED
    provider: Mapped[str] = mapped_column(String(64), default="google-gemini", nullable=False)
    model: Mapped[str] = mapped_column(String(64), nullable=False)
    prompt_template_version: Mapped[str] = mapped_column(String(32), default="1.0.0", nullable=False)
    sanitization_metadata: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    advisory_output: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    created_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    # Relationships
    organization = relationship("Organization")
    assessment = relationship("Assessment", backref="advisory_reports")
    finding = relationship("Finding", backref="advisory_reports")
    user = relationship("User")

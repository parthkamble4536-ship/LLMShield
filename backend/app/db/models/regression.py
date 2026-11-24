"""Database models for security regression cases, campaigns, and outcomes."""

from datetime import datetime, timezone
import uuid
from typing import Any
from sqlalchemy import DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.db.session import Base


def _gen_uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class RegressionCase(Base):
    """A parameterized security regression scenario derived from historical findings."""

    __tablename__ = "regression_cases"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_gen_uuid)
    org_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    test_code: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    baseline_finding_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="SET NULL"), nullable=True
    )
    baseline_severity: Mapped[str] = mapped_column(String(32), nullable=False)
    baseline_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    expected_outcome: Mapped[str] = mapped_column(String(32), default="SECURE", nullable=False)  # SECURE or VULNERABLE
    status: Mapped[str] = mapped_column(String(32), default="ACTIVE", nullable=False, index=True)  # ACTIVE, ARCHIVED
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    # Relationships
    organization = relationship("Organization")
    baseline_finding = relationship("Finding")


class RegressionCampaign(Base):
    """An execution campaign running a suite of regression cases against an authorized target."""

    __tablename__ = "regression_campaigns"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_gen_uuid)
    org_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    target_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    authorization_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("target_authorizations.id", ondelete="SET NULL"), nullable=True
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="PENDING", nullable=False, index=True)  # PENDING, RUNNING, COMPLETED, FAILED
    overall_status: Mapped[str | None] = mapped_column(
        String(32), nullable=True
    )  # CLEAN, REGRESSION_DETECTED, ATTENTION_REQUIRED
    total_cases: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    passed_cases: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    failed_cases: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # Relationships
    organization = relationship("Organization")
    target = relationship("Target")
    results = relationship("RegressionResult", back_populates="campaign", cascade="all, delete-orphan")


class RegressionResult(Base):
    """Outcome of evaluating an individual regression case within a campaign."""

    __tablename__ = "regression_results"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_gen_uuid)
    campaign_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("regression_campaigns.id", ondelete="CASCADE"), nullable=False, index=True
    )
    regression_case_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("regression_cases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    outcome: Mapped[str] = mapped_column(
        String(32), nullable=False, index=True
    )  # VULNERABILITY_RESOLVED, VULNERABILITY_PERSISTS, REGRESSION_DETECTED, INCONCLUSIVE
    execution_status: Mapped[str] = mapped_column(String(32), nullable=False)  # SECURE, VULNERABLE, ERROR
    score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    details: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    # Relationships
    campaign = relationship("RegressionCampaign", back_populates="results")
    case = relationship("RegressionCase")

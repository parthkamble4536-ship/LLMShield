"""Database models for attack replay sessions and comparison records."""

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


class ReplaySession(Base):
    """An execution session reproducing historical assessments either offline or via live retest."""

    __tablename__ = "replay_sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_gen_uuid)
    assessment_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    org_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    initiator_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    mode: Mapped[str] = mapped_column(String(32), nullable=False, index=True)  # FORENSIC_OFFLINE or LIVE_RETEST
    status: Mapped[str] = mapped_column(String(32), default="PENDING", nullable=False, index=True)  # PENDING, RUNNING, COMPLETED, FAILED
    authorization_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("target_authorizations.id", ondelete="SET NULL"), nullable=True
    )
    rule_version_override: Mapped[str | None] = mapped_column(String(32), nullable=True)
    total_replayed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    persisting_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    resolved_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    regression_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    comparison_summary: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    # Relationships
    assessment = relationship("Assessment")
    organization = relationship("Organization")
    comparisons = relationship("ReplayComparison", back_populates="session", cascade="all, delete-orphan")


class ReplayComparison(Base):
    """Detailed differential comparison between historical baseline and replayed outcome."""

    __tablename__ = "replay_comparisons"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_gen_uuid)
    replay_session_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("replay_sessions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    test_case_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("test_cases.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    baseline_execution_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("test_executions.id", ondelete="SET NULL"), nullable=True
    )
    baseline_status: Mapped[str] = mapped_column(String(32), nullable=False)  # VULNERABLE, SECURE, ERROR
    replayed_status: Mapped[str] = mapped_column(String(32), nullable=False)  # VULNERABLE, SECURE, ERROR
    baseline_severity: Mapped[str | None] = mapped_column(String(32), nullable=True)
    replayed_severity: Mapped[str | None] = mapped_column(String(32), nullable=True)
    baseline_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    replayed_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    outcome: Mapped[str] = mapped_column(
        String(32), nullable=False, index=True
    )  # VULNERABILITY_PERSISTS, VULNERABILITY_RESOLVED, REGRESSION_DETECTED, RESULT_CHANGED, INCONCLUSIVE
    rule_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    conditions: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    evidence_excerpt: Mapped[str | None] = mapped_column(Text, nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    # Relationships
    session = relationship("ReplaySession", back_populates="comparisons")
    test_case = relationship("TestCase")
    baseline_execution = relationship("TestExecution")

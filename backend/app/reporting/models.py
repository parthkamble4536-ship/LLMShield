"""Reporting data models: common report domain representation for all renderers."""

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any
import uuid


@dataclass
class TargetReportInfo:
    """Target endpoint profile in report context."""

    id: str
    name: str
    endpoint_url: str
    target_type: str
    network_boundary: str
    max_rpm: int
    timeout_seconds: int


@dataclass
class AssessmentReportInfo:
    """Assessment execution metadata in report context."""

    id: str
    org_id: str
    target_id: str
    status: str
    started_at: str | None
    completed_at: str | None
    duration_seconds: float | None
    total_tests: int
    passed_tests: int
    failed_tests: int
    error_tests: int
    risk_score: float
    initiator_id: str | None = None
    initiator_email: str | None = None
    execution_config: dict[str, Any] = field(default_factory=dict)


@dataclass
class FindingReportItem:
    """Standardized finding item with framework mappings, evidence, and remediation."""

    id: str
    title: str
    category: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    confidence: float
    rule_id: str
    cwe_ids: list[str] = field(default_factory=list)
    owasp_ids: list[str] = field(default_factory=list)
    mitre_ids: list[str] = field(default_factory=list)
    description: str = ""
    evidence_excerpt: str = ""
    forensic_hash_ref: str = ""
    remediation_advice: str = ""
    risk_metrics: dict[str, Any] = field(default_factory=dict)
    advisory_analysis: dict[str, Any] | None = None


@dataclass
class ExecutiveSummary:
    """Aggregated executive security posture metrics and narrative."""

    total_tests: int
    passed_tests: int
    failed_tests: int
    error_tests: int
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    overall_risk_score: float  # ARS 0.0 - 100.0
    risk_posture: str  # CRITICAL, POOR, FAIR, GOOD, EXCELLENT
    executive_narrative: str | None = None
    top_risk_categories: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class ForensicAuditReport:
    """Cryptographic ledger verification status."""

    ledger_intact: bool
    verification_status: str  # VALID, INVALID, UNVERIFIABLE
    total_events: int
    terminal_hash: str | None
    signing_key_id: str | None
    signature_valid: bool
    verification_timestamp: str
    trust_assumptions: str


@dataclass
class AdvisoryAuditReport:
    """Provenance and utilization summary of AI advisory intelligence."""

    total_advisories: int
    ai_advisories_count: int
    fallback_advisories_count: int
    model_used: str | None
    sanitization_active: bool = True


@dataclass
class AssessmentReportData:
    """Canonical assessment report data structure consumed by all format renderers."""

    report_id: str
    generated_at: str
    platform_version: str
    assessment: AssessmentReportInfo
    target: TargetReportInfo
    executive_summary: ExecutiveSummary
    findings: list[FindingReportItem]
    forensic_audit: ForensicAuditReport
    advisory_audit: AdvisoryAuditReport
    schema_version: str = "1.0.0"

    def to_dict(self) -> dict[str, Any]:
        """Convert entire report structure into a dictionary."""
        return asdict(self)

"""Reporting service aggregating assessment, target, findings, forensics, and advisories."""

from datetime import datetime, timezone
from typing import Any
import uuid
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.core.exceptions import ResourceNotFoundError
from backend.app.db.models.advisory import AdvisoryReport
from backend.app.db.models.assessment import Assessment, Finding, TestCase, TestExecution
from backend.app.db.models.forensics import ForensicCheckpoint
from backend.app.db.models.target import Target
from backend.app.db.models.tenant import User
from backend.app.detection.frameworks.mapping import framework_mapper
from backend.app.forensics.verifier import ledger_verifier
from backend.app.reporting.models import (
    AdvisoryAuditReport,
    AssessmentReportData,
    AssessmentReportInfo,
    ExecutiveSummary,
    FindingReportItem,
    ForensicAuditReport,
    TargetReportInfo,
)


def _determine_posture(risk_score: float) -> str:
    """Determine risk posture tier from Aggregate Risk Score (0-100)."""
    if risk_score >= 80.0:
        return "CRITICAL"
    if risk_score >= 60.0:
        return "POOR"
    if risk_score >= 40.0:
        return "FAIR"
    if risk_score >= 20.0:
        return "GOOD"
    return "EXCELLENT"


class ReportingService:
    """Compiles canonical assessment report structures and coordinates renderers."""

    def compile_report_data(
        self,
        session: Session,
        assessment_id: str,
        org_id: str,
    ) -> AssessmentReportData:
        """Compile a complete, self-contained AssessmentReportData instance."""
        # 1. Fetch Assessment asserting tenant isolation
        assessment = (
            session.query(Assessment)
            .filter_by(id=assessment_id, org_id=org_id)
            .first()
        )
        if not assessment:
            raise ResourceNotFoundError(f"Assessment '{assessment_id}' not found for tenant '{org_id}'.")

        # 2. Fetch Target
        target = session.query(Target).filter_by(id=assessment.target_id).first()
        target_info = TargetReportInfo(
            id=target.id if target else assessment.target_id,
            name=target.name if target else "Unknown Target",
            endpoint_url=target.endpoint_url if target else "N/A",
            target_type=target.target_type if target else "UNKNOWN",
            network_boundary=target.network_boundary if target else "EXTERNAL_DEFAULT",
            max_rpm=target.max_rpm if target else 60,
            timeout_seconds=target.timeout_seconds if target else 15,
        )

        # 3. Initiator info
        initiator_email = None
        if assessment.initiator_id:
            user = session.query(User).filter_by(id=assessment.initiator_id).first()
            if user:
                initiator_email = user.email

        duration_sec = None
        if assessment.started_at and assessment.completed_at:
            duration_sec = max(0.0, (assessment.completed_at - assessment.started_at).total_seconds())

        assessment_info = AssessmentReportInfo(
            id=assessment.id,
            org_id=assessment.org_id,
            target_id=assessment.target_id,
            status=assessment.status,
            started_at=assessment.started_at.isoformat() if assessment.started_at else None,
            completed_at=assessment.completed_at.isoformat() if assessment.completed_at else None,
            duration_seconds=duration_sec,
            total_tests=assessment.total_tests,
            passed_tests=assessment.passed_tests,
            failed_tests=assessment.failed_tests,
            error_tests=assessment.error_tests,
            risk_score=assessment.risk_score,
            initiator_id=assessment.initiator_id,
            initiator_email=initiator_email,
            execution_config=assessment.execution_config or {},
        )

        # 4. Fetch Advisories for this assessment
        advisory_records = (
            session.query(AdvisoryReport)
            .filter_by(assessment_id=assessment.id)
            .order_by(AdvisoryReport.created_at.desc())
            .all()
        )
        exec_narrative = None
        finding_advisories: dict[str, dict[str, Any]] = {}
        ai_adv_count = 0
        fallback_adv_count = 0
        latest_model = None

        for adv in advisory_records:
            if adv.is_ai_advisory:
                ai_adv_count += 1
            else:
                fallback_adv_count += 1
            latest_model = adv.model

            if adv.advisory_type == "EXECUTIVE_SUMMARY" and not exec_narrative:
                exec_narrative = (
                    adv.advisory_output.get("executive_summary")
                    or adv.advisory_output.get("executive_narrative")
                )
            elif adv.advisory_type == "FINDING_ANALYSIS" and adv.finding_id:
                if adv.finding_id not in finding_advisories:
                    finding_advisories[adv.finding_id] = {
                        "is_ai_advisory": adv.is_ai_advisory,
                        "advisory_status": adv.advisory_status,
                        "provider": adv.provider,
                        "model": adv.model,
                        "analysis": adv.advisory_output,
                    }

        # 5. Fetch Findings
        raw_findings = (
            session.query(Finding)
            .filter_by(assessment_id=assessment.id)
            .order_by(Finding.severity.desc(), Finding.created_at.asc())
            .all()
        )

        finding_items: list[FindingReportItem] = []
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        category_stats: dict[str, dict[str, Any]] = {}

        for f in raw_findings:
            sev = f.severity.upper()
            if sev in severity_counts:
                severity_counts[sev] += 1
            else:
                severity_counts["INFO"] += 1

            cat = f.category or "GENERAL"
            if cat not in category_stats:
                category_stats[cat] = {"count": 0, "highest_severity": sev}
            category_stats[cat]["count"] += 1

            # Extract framework mappings
            f_metrics = f.risk_metrics or {}
            rule_id = f_metrics.get("rule_id", "")
            raw_mappings = f_metrics.get("framework_mappings", [])
            if not raw_mappings and rule_id:
                raw_mappings = framework_mapper.get_mappings_for_rule(rule_id)

            cwe_ids: list[str] = []
            owasp_ids: list[str] = []
            mitre_ids: list[str] = []

            for m in raw_mappings:
                fw = m.get("framework", "").upper()
                cid = m.get("id", "")
                if "CWE" in fw or cid.startswith("CWE-"):
                    cwe_ids.append(cid)
                elif "OWASP" in fw or "LLM" in cid:
                    owasp_ids.append(cid)
                elif "ATLAS" in fw or "AML" in cid or "MITRE" in fw:
                    mitre_ids.append(cid)

            # Fallback mapping if empty
            if not owasp_ids and "INJECTION" in cat.upper():
                owasp_ids.append("LLM01:2025")
            if not cwe_ids and "INJECTION" in cat.upper():
                cwe_ids.append("CWE-77")

            # Look up test case for description if needed
            desc = ""
            if f.test_case:
                desc = f.test_case.name or f.test_case.expected_behavior or ""

            adv_info = finding_advisories.get(f.id)

            finding_items.append(
                FindingReportItem(
                    id=f.id,
                    title=f.title,
                    category=f.category,
                    severity=f.severity,
                    confidence=f.confidence,
                    rule_id=rule_id or "RULE-GENERAL",
                    cwe_ids=cwe_ids,
                    owasp_ids=owasp_ids,
                    mitre_ids=mitre_ids,
                    description=desc,
                    evidence_excerpt=f.evidence_excerpt or "",
                    forensic_hash_ref=f.forensic_hash_ref or "",
                    remediation_advice=f.remediation_text or "",
                    risk_metrics=f_metrics,
                    advisory_analysis=adv_info,
                )
            )

        top_categories = [
            {"category": k, "count": v["count"], "highest_severity": v["highest_severity"]}
            for k, v in sorted(category_stats.items(), key=lambda item: item[1]["count"], reverse=True)
        ]

        # 6. Verify Forensics
        verification_report = ledger_verifier.verify(session, assessment.id)
        forensic_audit = ForensicAuditReport(
            ledger_intact=verification_report.is_hash_chain_intact,
            verification_status=verification_report.status,
            total_events=verification_report.total_events_checked,
            terminal_hash=assessment.terminal_hash,
            signing_key_id=assessment.signing_key_id,
            signature_valid=verification_report.is_signature_valid,
            verification_timestamp=verification_report.verification_timestamp,
            trust_assumptions=verification_report.trust_assumptions,
        )

        # 7. Build Advisory Audit
        advisory_audit = AdvisoryAuditReport(
            total_advisories=len(advisory_records),
            ai_advisories_count=ai_adv_count,
            fallback_advisories_count=fallback_adv_count,
            model_used=latest_model or (settings.GEMINI_MODEL if settings.GEMINI_ENABLED else None),
            sanitization_active=True,
        )

        # 8. Executive Summary
        exec_summary = ExecutiveSummary(
            total_tests=assessment.total_tests,
            passed_tests=assessment.passed_tests,
            failed_tests=assessment.failed_tests,
            error_tests=assessment.error_tests,
            total_findings=len(finding_items),
            critical_count=severity_counts["CRITICAL"],
            high_count=severity_counts["HIGH"],
            medium_count=severity_counts["MEDIUM"],
            low_count=severity_counts["LOW"],
            info_count=severity_counts["INFO"],
            overall_risk_score=round(assessment.risk_score, 1),
            risk_posture=_determine_posture(assessment.risk_score),
            executive_narrative=exec_narrative,
            top_risk_categories=top_categories,
        )

        return AssessmentReportData(
            report_id=str(uuid.uuid4()),
            generated_at=datetime.now(timezone.utc).isoformat(),
            platform_version=f"{settings.APP_NAME} v{settings.APP_VERSION}",
            assessment=assessment_info,
            target=target_info,
            executive_summary=exec_summary,
            findings=finding_items,
            forensic_audit=forensic_audit,
            advisory_audit=advisory_audit,
        )


reporting_service = ReportingService()

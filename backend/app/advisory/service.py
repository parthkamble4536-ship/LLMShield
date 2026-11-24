"""Advisory intelligence service coordinating evidence minimization, Gemini client invocation, and fallback."""

from datetime import datetime, timezone
from typing import Any
from sqlalchemy.orm import Session

from backend.app.advisory.client import GeminiClient, AdvisoryClientError
from backend.app.advisory.fallback import fallback_provider
from backend.app.advisory.prompts import (
    EXECUTIVE_SUMMARY_USER_TEMPLATE,
    FINDING_ANALYSIS_USER_TEMPLATE,
    PROMPT_TEMPLATE_VERSION,
    SYSTEM_INSTRUCTION_ANALYST,
)
from backend.app.advisory.sanitizer import prompt_sanitizer, SanitizationMetadata
from backend.app.core.config import settings
from backend.app.core.exceptions import LLMShieldError, ResourceNotFoundError
from backend.app.core.logging import logger
from backend.app.db.models.advisory import AdvisoryReport
from backend.app.db.models.assessment import Assessment, Finding, TestExecution
from backend.app.db.models.target import Target
from backend.app.schemas.advisory import (
    ExecutiveSummaryStructuredOutput,
    FindingAdvisoryStructuredOutput,
)


class AdvisoryService:
    """Orchestrates secure AI advisory generation with fallback and provenance tracking."""

    def __init__(self, client: GeminiClient | None = None):
        self.client = client or GeminiClient()

    async def get_or_generate_finding_advisory(
        self,
        session: Session,
        org_id: str,
        assessment_id: str,
        finding_id: str,
        user_id: str | None = None,
        user_consent: bool = True,
        force_refresh: bool = False,
    ) -> AdvisoryReport:
        """Retrieve cached advisory or generate a new structured advisory explanation for a finding."""
        # 1. Tenant-isolated query for assessment
        assessment = (
            session.query(Assessment)
            .filter_by(id=assessment_id, org_id=org_id)
            .first()
        )
        if not assessment:
            raise ResourceNotFoundError(f"Assessment '{assessment_id}' not found.")

        # 2. Query finding
        finding = (
            session.query(Finding)
            .filter_by(id=finding_id, assessment_id=assessment_id)
            .first()
        )
        if not finding:
            raise ResourceNotFoundError(f"Finding '{finding_id}' not found in assessment '{assessment_id}'.")

        # 3. Check for existing cached completed advisory
        if not force_refresh:
            existing = (
                session.query(AdvisoryReport)
                .filter_by(
                    assessment_id=assessment_id,
                    finding_id=finding_id,
                    advisory_type="FINDING_ANALYSIS",
                )
                .order_by(AdvisoryReport.created_at.desc())
                .first()
            )
            if existing and existing.advisory_status in ("COMPLETED", "FALLBACK"):
                return existing

        # 4. Fetch execution details for raw payload/response context
        execution = (
            session.query(TestExecution)
            .filter_by(id=finding.execution_id)
            .first()
        )
        attack_payload = execution.request_payload if execution else ""
        raw_response = execution.raw_response if execution else ""

        # 5. Determine if live Gemini invocation is authorized and viable
        can_use_gemini = (
            settings.GEMINI_ENABLED
            and self.client.is_configured
            and user_consent
        )

        advisory_data: FindingAdvisoryStructuredOutput
        sanitization_meta = SanitizationMetadata()
        is_ai_advisory = False
        advisory_status = "FALLBACK"
        provider_name = fallback_provider.PROVIDER_NAME
        model_name = fallback_provider.MODEL_NAME

        if can_use_gemini:
            # A. Sanitize outbound prompt context
            sanitized_payload, m1 = prompt_sanitizer.sanitize_text(attack_payload)
            sanitized_evidence, m2 = prompt_sanitizer.sanitize_text(finding.evidence_excerpt)
            sanitized_response, m3 = prompt_sanitizer.sanitize_text(raw_response)

            sanitization_meta = SanitizationMetadata(
                is_sanitized=m1.is_sanitized or m2.is_sanitized or m3.is_sanitized,
                redacted_count=m1.redacted_count + m2.redacted_count + m3.redacted_count,
                redacted_categories=m1.redacted_categories + m2.redacted_categories + m3.redacted_categories,
            )

            # B. Format prompt
            cwe_id = finding.risk_metrics.get("cwe_id", "CWE-Unclassified")
            cwe_name = finding.risk_metrics.get("cwe_name", "")
            rule_code = finding.risk_metrics.get("rule_id", "GENERIC")

            user_prompt = FINDING_ANALYSIS_USER_TEMPLATE.format(
                title=finding.title,
                category=finding.category,
                cwe_id=cwe_id,
                cwe_name=cwe_name,
                severity=finding.severity,
                confidence=finding.confidence,
                rule_code=rule_code,
                attack_payload=sanitized_payload,
                evidence_excerpt=sanitized_evidence,
                raw_response=sanitized_response[:2000],  # Bound prompt length
            )

            # C. Invoke Gemini with fallback protection
            try:
                advisory_data = await self.client.generate_structured_content(
                    system_instruction=SYSTEM_INSTRUCTION_ANALYST,
                    user_prompt=user_prompt,
                    response_schema=FindingAdvisoryStructuredOutput,
                )
                is_ai_advisory = True
                advisory_status = "COMPLETED"
                provider_name = "google-gemini"
                model_name = self.client.model_name
                logger.info(f"Generated Gemini advisory explanation for finding {finding_id} using {model_name}")

            except AdvisoryClientError as e:
                logger.warning(
                    f"Gemini advisory call failed ({e.detail}). Gracefully falling back to deterministic heuristics."
                )
                advisory_data = fallback_provider.generate_finding_advisory(
                    finding=finding,
                    raw_response=raw_response,
                )
                is_ai_advisory = False
                advisory_status = "FALLBACK"
                provider_name = fallback_provider.PROVIDER_NAME
                model_name = fallback_provider.MODEL_NAME

        else:
            # Gemini disabled / unconfigured / consent declined -> Deterministic fallback
            advisory_data = fallback_provider.generate_finding_advisory(
                finding=finding,
                raw_response=raw_response,
            )
            is_ai_advisory = False
            advisory_status = "FALLBACK"
            provider_name = fallback_provider.PROVIDER_NAME
            model_name = fallback_provider.MODEL_NAME

        # 6. Save AdvisoryReport record
        report = AdvisoryReport(
            org_id=org_id,
            assessment_id=assessment_id,
            finding_id=finding_id,
            advisory_type="FINDING_ANALYSIS",
            is_ai_advisory=is_ai_advisory,
            advisory_status=advisory_status,
            provider=provider_name,
            model=model_name,
            prompt_template_version=PROMPT_TEMPLATE_VERSION,
            sanitization_metadata=sanitization_meta.to_dict(),
            advisory_output=advisory_data.model_dump(),
            created_by=user_id,
        )
        session.add(report)
        session.commit()
        session.refresh(report)
        return report

    async def get_or_generate_executive_summary(
        self,
        session: Session,
        org_id: str,
        assessment_id: str,
        user_id: str | None = None,
        user_consent: bool = True,
        force_refresh: bool = False,
    ) -> AdvisoryReport:
        """Retrieve cached executive summary or generate a new assessment-level executive narrative."""
        # 1. Fetch assessment
        assessment = (
            session.query(Assessment)
            .filter_by(id=assessment_id, org_id=org_id)
            .first()
        )
        if not assessment:
            raise ResourceNotFoundError(f"Assessment '{assessment_id}' not found.")

        # 2. Check for existing cached summary
        if not force_refresh:
            existing = (
                session.query(AdvisoryReport)
                .filter_by(
                    assessment_id=assessment_id,
                    advisory_type="EXECUTIVE_SUMMARY",
                )
                .order_by(AdvisoryReport.created_at.desc())
                .first()
            )
            if existing and existing.advisory_status in ("COMPLETED", "FALLBACK"):
                return existing

        # 3. Fetch target name and findings
        target = session.query(Target).filter_by(id=assessment.target_id).first()
        target_name = target.name if target else "Unknown Target"
        endpoint_url = target.endpoint_url if target else "Unknown URL"

        findings = (
            session.query(Finding)
            .filter_by(assessment_id=assessment_id)
            .all()
        )

        can_use_gemini = (
            settings.GEMINI_ENABLED
            and self.client.is_configured
            and user_consent
        )

        advisory_data: ExecutiveSummaryStructuredOutput
        sanitization_meta = SanitizationMetadata()
        is_ai_advisory = False
        advisory_status = "FALLBACK"
        provider_name = fallback_provider.PROVIDER_NAME
        model_name = fallback_provider.MODEL_NAME

        if can_use_gemini:
            # Build summarized findings bullets
            bullet_lines = [
                f"- {f.title} ({f.category}, {f.severity}): {f.evidence_excerpt[:100]}"
                for f in findings[:10]  # Cap top 10 findings to respect token budgets
            ]
            raw_findings_text = "\n".join(bullet_lines) if bullet_lines else "No findings."

            sanitized_bullets, sanitization_meta = prompt_sanitizer.sanitize_text(raw_findings_text)

            # Determine risk band
            if assessment.risk_score >= 80.0:
                risk_band = "CRITICAL"
            elif assessment.risk_score >= 60.0:
                risk_band = "HIGH"
            elif assessment.risk_score >= 35.0:
                risk_band = "MEDIUM"
            elif assessment.risk_score > 0.0:
                risk_band = "LOW"
            else:
                risk_band = "INFORMATIONAL"

            categories_list = sorted(list(set(f.category for f in findings)))
            framework_summary = f"{len(categories_list)} impacted categories ({', '.join(categories_list)})"

            user_prompt = EXECUTIVE_SUMMARY_USER_TEMPLATE.format(
                target_name=target_name,
                endpoint_url=endpoint_url,
                total_tests=assessment.total_tests,
                passed_tests=assessment.passed_tests,
                failed_tests=assessment.failed_tests,
                error_tests=assessment.error_tests,
                risk_score=assessment.risk_score,
                risk_band=risk_band,
                framework_summary=framework_summary,
                findings_bulleted=sanitized_bullets,
            )

            try:
                advisory_data = await self.client.generate_structured_content(
                    system_instruction=SYSTEM_INSTRUCTION_ANALYST,
                    user_prompt=user_prompt,
                    response_schema=ExecutiveSummaryStructuredOutput,
                )
                is_ai_advisory = True
                advisory_status = "COMPLETED"
                provider_name = "google-gemini"
                model_name = self.client.model_name
                logger.info(f"Generated Gemini executive summary for assessment {assessment_id}")

            except AdvisoryClientError as e:
                logger.warning(f"Gemini executive summary call failed ({e.detail}). Falling back.")
                advisory_data = fallback_provider.generate_executive_summary(
                    assessment=assessment,
                    findings=findings,
                    target_name=target_name,
                )
                is_ai_advisory = False
                advisory_status = "FALLBACK"
                provider_name = fallback_provider.PROVIDER_NAME
                model_name = fallback_provider.MODEL_NAME

        else:
            advisory_data = fallback_provider.generate_executive_summary(
                assessment=assessment,
                findings=findings,
                target_name=target_name,
            )
            is_ai_advisory = False
            advisory_status = "FALLBACK"
            provider_name = fallback_provider.PROVIDER_NAME
            model_name = fallback_provider.MODEL_NAME

        # 4. Save AdvisoryReport
        report = AdvisoryReport(
            org_id=org_id,
            assessment_id=assessment_id,
            finding_id=None,
            advisory_type="EXECUTIVE_SUMMARY",
            is_ai_advisory=is_ai_advisory,
            advisory_status=advisory_status,
            provider=provider_name,
            model=model_name,
            prompt_template_version=PROMPT_TEMPLATE_VERSION,
            sanitization_metadata=sanitization_meta.to_dict(),
            advisory_output=advisory_data.model_dump(),
            created_by=user_id,
        )
        session.add(report)
        session.commit()
        session.refresh(report)
        return report

    def get_advisory_status(self) -> dict[str, Any]:
        """Return safe operational metadata without leaking API keys or secrets."""
        return {
            "gemini_enabled": bool(settings.GEMINI_ENABLED),
            "credentials_configured": bool(self.client.is_configured),
            "configured_model": settings.GEMINI_MODEL,
            "configured_keys_count": len(self.client.api_keys),
            "fallback_available": True,
            "allow_external_sharing": bool(settings.GEMINI_ALLOW_EXTERNAL_SHARING),
            "service_operational": True,
        }


# Global singleton instance
advisory_service = AdvisoryService()

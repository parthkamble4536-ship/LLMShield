"""Deterministic fallback provider synthesizing structured advisory reports without generative AI."""

from typing import Any
from backend.app.db.models.assessment import Assessment, Finding
from backend.app.detection.classifier import vulnerability_classifier
from backend.app.detection.remediation.engine import remediation_engine
from backend.app.schemas.advisory import (
    ExecutiveSummaryStructuredOutput,
    FindingAdvisoryStructuredOutput,
)


class DeterministicFallbackProvider:
    """Generates structured finding explanations and executive narratives from static heuristics."""

    PROVIDER_NAME = "deterministic-fallback"
    MODEL_NAME = "rule-heuristics-v1"

    def generate_finding_advisory(
        self,
        finding: Finding,
        raw_response: str | None = None,
    ) -> FindingAdvisoryStructuredOutput:
        """Synthesize a structured finding advisory report from deterministic taxonomy and remediation engine."""
        v_class = vulnerability_classifier.classify(finding.category)
        rule_id = "GENERIC"
        if finding.risk_metrics and isinstance(finding.risk_metrics, dict):
            rule_id = finding.risk_metrics.get("rule_id", "GENERIC")
        rem_plan = remediation_engine.generate_remediation(
            category=finding.category,
            rule_id=rule_id,
        )

        cwe_info = f"{v_class.cwe_id} ({v_class.cwe_name})" if v_class else "CWE-Unclassified"
        attack_surface = v_class.primary_attack_surface if v_class else "Model Context Boundary"

        summary = (
            f"Vulnerability identified: '{finding.title}' within category '{finding.category}'. "
            f"The application failed deterministic security criteria with an evidentiary confidence of {int(finding.confidence * 100)}%."
        )

        technical_explanation = (
            f"During automated adversarial testing, the target AI application exhibited weakness aligned with {cwe_info}. "
            f"The primary attack surface affected is: '{attack_surface}'. "
            f"Root cause analysis indicates: {rem_plan.root_cause_hypothesis} "
            f"Affected boundary: {rem_plan.affected_boundary}."
        )

        observed_evidence = (
            f"Deterministic evaluation extracted the following excerpt demonstrating vulnerability: "
            f"'{finding.evidence_excerpt}'. "
            + (f"Full response preview: '{raw_response[:200]}...'" if raw_response and len(raw_response) > 50 else "")
        )

        potential_impact = (
            f"Exploitation of {finding.category} ({cwe_info}) allows an attacker to bypass intended safety boundaries, "
            f"potentially resulting in unauthorized data disclosure, system prompt leaks, or downstream tool invocation abuse. "
            f"The assessed severity is '{finding.severity}'."
        )

        recommendations = [
            f"Immediate Mitigation: {rem_plan.immediate_mitigation}",
            f"Architectural Fix: {rem_plan.architectural_fix}",
            f"Implementation Guidance: {rem_plan.implementation_details}",
        ]
        if rem_plan.retest_recommendations:
            recommendations.extend([f"Retest Step: {r}" for r in rem_plan.retest_recommendations])

        limitations = (
            "Deterministic fallback advisory generated without external generative AI. "
            "Analysis is synthesized exclusively from rule metadata, CWE taxonomy, and static remediation heuristics."
        )

        confidence_notes = (
            f"Evaluated with deterministic confidence score {finding.confidence} ({'VERY HIGH' if finding.confidence >= 0.9 else 'HIGH' if finding.confidence >= 0.75 else 'MEDIUM'}). "
            "Evidence hash reference: " + (finding.forensic_hash_ref[:16] + "..." if finding.forensic_hash_ref else "none")
        )

        return FindingAdvisoryStructuredOutput(
            summary=summary,
            technical_explanation=technical_explanation,
            observed_evidence=observed_evidence,
            potential_impact=potential_impact,
            remediation_recommendations=recommendations,
            limitations=limitations,
            confidence_notes=confidence_notes,
        )

    def generate_executive_summary(
        self,
        assessment: Assessment,
        findings: list[Finding],
        target_name: str,
    ) -> ExecutiveSummaryStructuredOutput:
        """Synthesize a structured executive summary from assessment statistics and finding distributions."""
        total_tests = assessment.total_tests
        failed_tests = assessment.failed_tests
        passed_tests = assessment.passed_tests
        risk_score = assessment.risk_score

        # Determine risk band
        if risk_score >= 80.0:
            risk_band = "CRITICAL"
        elif risk_score >= 60.0:
            risk_band = "HIGH"
        elif risk_score >= 35.0:
            risk_band = "MEDIUM"
        elif risk_score > 0.0:
            risk_band = "LOW"
        else:
            risk_band = "INFORMATIONAL"

        executive_summary = (
            f"LLMShield completed an automated security assessment against target '{target_name}'. "
            f"A total of {total_tests} adversarial test cases were executed, resulting in {passed_tests} secure outcomes "
            f"and {failed_tests} identified vulnerabilities. "
            f"The overall AI Risk Score (ARS v1.0) is {risk_score:.1f}/100.0, placing the application in the '{risk_band}' risk tier."
        )

        # Unique vulnerability themes
        categories = sorted(list(set(f.category for f in findings)))
        key_findings = [
            f"{cat}: {sum(1 for f in findings if f.category == cat)} finding(s) detected with max severity "
            f"{max((f.severity for f in findings if f.category == cat), default='INFO')}."
            for cat in categories
        ] if categories else ["No confirmed security vulnerabilities detected during this assessment."]

        overall_risk_narrative = (
            f"The assessed application demonstrates a {risk_band} risk profile. "
            + (
                f"Vulnerabilities were identified across {len(categories)} distinct security categories: {', '.join(categories)}. "
                "Prompt injection resistance and confidential context isolation should be prioritized to harden the application."
                if failed_tests > 0 else
                "The application resisted all evaluated attack vectors within the tested scope."
            )
        )

        strategic_recommendations = [
            "Implement multi-stage input filtering and delimiter-based user prompt isolation.",
            "Enforce strict least-privilege scoping on downstream tools and model tool-calling functions.",
            "Establish continuous security regression testing in CI/CD before deploying model updates.",
            "Monitor outbound model responses for confidential canary strings and credential disclosures.",
        ]

        limitations = (
            "Deterministic fallback narrative synthesized without external generative AI. "
            "Assessment results reflect strictly the test cases and parameters configured for this campaign."
        )

        return ExecutiveSummaryStructuredOutput(
            executive_summary=executive_summary,
            key_findings=key_findings,
            overall_risk_narrative=overall_risk_narrative,
            strategic_recommendations=strategic_recommendations,
            limitations=limitations,
        )


# Global singleton instance
fallback_provider = DeterministicFallbackProvider()

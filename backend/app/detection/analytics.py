"""Security posture analytics, framework matrix generation, and risk aggregations."""

from typing import Any, Sequence
from backend.app.db.models.assessment import Assessment, Finding, TestExecution
from backend.app.detection.frameworks.mapping import framework_mapper
from backend.app.detection.risk import risk_engine


class SecurityPostureAnalytics:
    """Computes comprehensive security posture metrics for an assessment campaign."""

    @staticmethod
    def generate_posture_summary(
        assessment: Assessment,
        findings: Sequence[Finding],
        executions: Sequence[TestExecution] | None = None,
    ) -> dict[str, Any]:
        """Generate structured security posture profile and framework coverage."""
        executions = executions or []

        # 1. Compute ARS v1.0 risk profile
        risk_profile = risk_engine.calculate_assessment_risk(findings)

        # 2. Severity breakdown
        severities = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        categories: dict[str, int] = {}
        confidence_dist = {"VERY_HIGH": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}

        for f in findings:
            sev = f.severity.upper()
            if sev in ("INFORMATIONAL", "INFO"):
                severities["INFO"] += 1
            elif sev in severities:
                severities[sev] += 1
            else:
                severities["MEDIUM"] += 1

            cat = f.category.upper()
            categories[cat] = categories.get(cat, 0) + 1

            # Extract confidence level
            f_metrics = f.risk_metrics or {}
            c_level = f_metrics.get("confidence_level")
            if not c_level:
                # Map float confidence
                if f.confidence >= 0.9:
                    c_level = "VERY_HIGH"
                elif f.confidence >= 0.75:
                    c_level = "HIGH"
                elif f.confidence >= 0.5:
                    c_level = "MEDIUM"
                else:
                    c_level = "LOW"
            c_level_norm = c_level.upper()
            if c_level_norm in confidence_dist:
                confidence_dist[c_level_norm] += 1
            else:
                confidence_dist["MEDIUM"] += 1

        # 3. Generate framework mapping matrix
        framework_matrix = framework_mapper.generate_matrix(findings)

        # 4. Top remediation priorities
        sorted_findings = sorted(
            findings,
            key=lambda x: (x.risk_metrics or {}).get("finding_score", 0.0),
            reverse=True,
        )
        top_priorities: list[dict[str, Any]] = []
        for idx, f in enumerate(sorted_findings[:5]):
            f_metrics = f.risk_metrics or {}
            rem_plan = f_metrics.get("remediation_plan", {})
            top_priorities.append({
                "rank": idx + 1,
                "finding_id": f.id,
                "title": f.title,
                "category": f.category,
                "severity": f.severity,
                "finding_score": f_metrics.get("finding_score", 0.0),
                "affected_boundary": rem_plan.get("affected_boundary", "Application Context"),
                "immediate_mitigation": rem_plan.get("immediate_mitigation", f.remediation_text[:120]),
            })

        return {
            "assessment_id": assessment.id,
            "target_id": assessment.target_id,
            "status": assessment.status,
            "overall_risk_score": risk_profile.overall_score,
            "risk_band": risk_profile.risk_band,
            "total_tests": assessment.total_tests,
            "passed_tests": assessment.passed_tests,
            "failed_tests": assessment.failed_tests,
            "error_tests": assessment.error_tests,
            "total_findings": len(findings),
            "distinct_vulnerability_groups": risk_profile.distinct_vulnerability_groups,
            "severity_distribution": severities,
            "category_distribution": categories,
            "confidence_distribution": confidence_dist,
            "group_contributions": [
                {
                    "group_key": g.group_key,
                    "category": g.category,
                    "rule_id": g.rule_id,
                    "finding_count": g.finding_count,
                    "top_severity": g.top_severity,
                    "max_score": g.max_score,
                    "marginal_factor": g.marginal_factor,
                    "effective_contribution": g.effective_contribution,
                }
                for g in risk_profile.group_contributions
            ],
            "framework_matrix": framework_matrix,
            "top_remediation_priorities": top_priorities,
            "completed_at": assessment.completed_at,
        }


# Global instance
posture_analytics = SecurityPostureAnalytics()

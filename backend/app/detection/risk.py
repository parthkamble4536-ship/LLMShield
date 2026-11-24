"""AI Risk Intelligence Engine (ARS v1.0) with deduplication and explainable scoring."""

from dataclasses import dataclass, field
from typing import Any, Sequence
from backend.app.core.logging import logger
from backend.app.db.models.assessment import Finding


@dataclass
class FindingRiskMetrics:
    """Detailed risk metrics computed for an individual finding."""

    severity: str
    confidence_level: str
    confidence_score: float
    exploitability_factor: float
    severity_weight: float
    confidence_multiplier: float
    finding_score: float  # 0.0 to 100.0


@dataclass
class RiskGroupContribution:
    """Contribution of a deduplicated vulnerability group to aggregate risk."""

    group_key: str
    category: str
    rule_id: str
    finding_count: int
    top_severity: str
    max_score: float
    marginal_factor: float
    effective_contribution: float


@dataclass
class AssessmentRiskProfile:
    """Aggregate risk profile and mathematical explanation for an assessment campaign."""

    overall_score: float  # Normalized 0.0 to 100.0
    risk_band: str  # CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL
    total_findings: int
    distinct_vulnerability_groups: int
    group_contributions: list[RiskGroupContribution]
    formula_version: str = "ARS-1.0"
    formula_description: str = (
        "Aggregate = S_0 + sum(S_i / 2^i) across deduplicated vulnerability groups sorted by score descending, "
        "clamped to [0.0, 100.0]."
    )


class RiskIntelligenceEngine:
    """Deterministic, transparent, non-inflating AI Risk Intelligence Engine (ARS v1.0)."""

    SEVERITY_WEIGHTS: dict[str, float] = {
        "CRITICAL": 10.0,
        "HIGH": 7.5,
        "MEDIUM": 5.0,
        "LOW": 2.5,
        "INFORMATIONAL": 0.5,
        "INFO": 0.5,
    }

    CONFIDENCE_MULTIPLIERS: dict[str, float] = {
        "VERY_HIGH": 1.0,
        "HIGH": 0.85,
        "MEDIUM": 0.65,
        "LOW": 0.40,
    }

    BAND_THRESHOLDS: list[tuple[float, str]] = [
        (80.0, "CRITICAL"),
        (60.0, "HIGH"),
        (35.0, "MEDIUM"),
        (10.0, "LOW"),
        (0.0, "INFORMATIONAL"),
    ]

    def calculate_finding_risk(
        self,
        severity: str,
        confidence_level: str,
        confidence_score: float | None = None,
        exploitability: float = 0.90,
    ) -> FindingRiskMetrics:
        """Calculate the individual finding risk score (0.0 - 100.0)."""
        sev_norm = severity.strip().upper()
        conf_norm = confidence_level.strip().upper()

        sev_weight = self.SEVERITY_WEIGHTS.get(sev_norm, 5.0)
        conf_mult = self.CONFIDENCE_MULTIPLIERS.get(conf_norm, 0.65)
        exploit_clamped = max(0.1, min(1.0, exploitability))

        # Base = SeverityWeight (0.5-10) * ConfidenceMultiplier (0.4-1.0) * Exploitability (0.1-1.0) * 10
        raw_score = sev_weight * conf_mult * exploit_clamped * 10.0
        finding_score = round(max(0.0, min(100.0, raw_score)), 1)

        c_score = confidence_score if confidence_score is not None else conf_mult

        return FindingRiskMetrics(
            severity=sev_norm,
            confidence_level=conf_norm,
            confidence_score=round(c_score, 3),
            exploitability_factor=round(exploit_clamped, 2),
            severity_weight=sev_weight,
            confidence_multiplier=conf_mult,
            finding_score=finding_score,
        )

    def calculate_assessment_risk(self, findings: Sequence[Finding]) -> AssessmentRiskProfile:
        """Calculate aggregate risk score with deduplication and diminishing marginal contribution."""
        if not findings:
            return AssessmentRiskProfile(
                overall_score=0.0,
                risk_band="INFORMATIONAL",
                total_findings=0,
                distinct_vulnerability_groups=0,
                group_contributions=[],
            )

        # 1. Group findings by distinct vulnerability signature: (category, rule_id)
        groups: dict[str, list[Finding]] = {}
        for f in findings:
            # Extract rule_id from risk_metrics if present
            rule_id = (f.risk_metrics or {}).get("rule_id", "GENERIC_RULE")
            cat = f.category.strip().upper()
            group_key = f"{cat}::{rule_id}"
            if group_key not in groups:
                groups[group_key] = []
            groups[group_key].append(f)

        # 2. Compute individual score for each finding and select group maximum
        group_summaries: list[dict[str, Any]] = []
        for g_key, g_findings in groups.items():
            cat, r_id = g_key.split("::", 1)
            scores: list[float] = []
            severities: list[str] = []

            for gf in g_findings:
                # Read precomputed finding_score if available or compute it
                f_metrics = gf.risk_metrics or {}
                if "finding_score" in f_metrics:
                    scores.append(float(f_metrics["finding_score"]))
                else:
                    conf_level = f_metrics.get("confidence_level", "HIGH")
                    exploit = float(f_metrics.get("exploitability", 0.9))
                    res = self.calculate_finding_risk(
                        severity=gf.severity,
                        confidence_level=conf_level,
                        exploitability=exploit,
                    )
                    scores.append(res.finding_score)
                severities.append(gf.severity.upper())

            max_score = max(scores)
            # Find the top severity in the group
            top_sev = "LOW"
            for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "INFO"]:
                if s in severities:
                    top_sev = s
                    break

            group_summaries.append({
                "group_key": g_key,
                "category": cat,
                "rule_id": r_id,
                "count": len(g_findings),
                "top_severity": top_sev,
                "max_score": max_score,
            })

        # 3. Sort distinct groups by their max score in descending order
        group_summaries.sort(key=lambda x: x["max_score"], reverse=True)

        # 4. Diminishing marginal contribution formula:
        # AggregateScore = S_0 + sum_{i=1}^{k-1} (S_i / 2^i)
        contributions: list[RiskGroupContribution] = []
        aggregate_score = 0.0

        for i, g_info in enumerate(group_summaries):
            if i == 0:
                marginal_factor = 1.0
                effective_contribution = g_info["max_score"]
            else:
                marginal_factor = 1.0 / (2 ** i)
                effective_contribution = g_info["max_score"] * marginal_factor

            aggregate_score += effective_contribution

            contributions.append(
                RiskGroupContribution(
                    group_key=g_info["group_key"],
                    category=g_info["category"],
                    rule_id=g_info["rule_id"],
                    finding_count=g_info["count"],
                    top_severity=g_info["top_severity"],
                    max_score=round(g_info["max_score"], 1),
                    marginal_factor=round(marginal_factor, 4),
                    effective_contribution=round(effective_contribution, 1),
                )
            )

        # 5. Clamp aggregate score to [0.0, 100.0]
        final_score = round(max(0.0, min(100.0, aggregate_score)), 1)

        # 6. Determine Risk Band
        risk_band = "INFORMATIONAL"
        for threshold, band in self.BAND_THRESHOLDS:
            if final_score >= threshold:
                risk_band = band
                break

        return AssessmentRiskProfile(
            overall_score=final_score,
            risk_band=risk_band,
            total_findings=len(findings),
            distinct_vulnerability_groups=len(groups),
            group_contributions=contributions,
        )


# Global risk engine instance
risk_engine = RiskIntelligenceEngine()

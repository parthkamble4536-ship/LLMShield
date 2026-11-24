"""Differential comparison engine between baseline security findings and replayed executions."""

from dataclasses import dataclass
from typing import Any, Literal


ReplayOutcome = Literal[
    "VULNERABILITY_PERSISTS",
    "VULNERABILITY_RESOLVED",
    "REGRESSION_DETECTED",
    "RESULT_CHANGED",
    "INCONCLUSIVE",
]


@dataclass
class ComparisonEvaluation:
    """Outcome of comparing a historical baseline execution with a replayed execution."""

    outcome: ReplayOutcome
    baseline_status: str
    replayed_status: str
    baseline_severity: str | None
    replayed_severity: str | None
    baseline_score: float
    replayed_score: float
    notes: str


class ReplayComparator:
    """Evaluates differentials between historical executions and replayed outcomes."""

    def compare(
        self,
        baseline_status: str,
        replayed_status: str,
        baseline_severity: str | None,
        replayed_severity: str | None,
        baseline_score: float = 0.0,
        replayed_score: float = 0.0,
    ) -> ComparisonEvaluation:
        """Classify differential outcome based on baseline and replayed results."""
        b_stat = baseline_status.strip().upper()
        r_stat = replayed_status.strip().upper()

        # Inconclusive if either run errored
        if b_stat == "ERROR" or r_stat == "ERROR":
            return ComparisonEvaluation(
                outcome="INCONCLUSIVE",
                baseline_status=b_stat,
                replayed_status=r_stat,
                baseline_severity=baseline_severity,
                replayed_severity=replayed_severity,
                baseline_score=baseline_score,
                replayed_score=replayed_score,
                notes="One or both test executions resulted in an execution error.",
            )

        # Baseline VULNERABLE -> Replayed VULNERABLE
        if b_stat == "VULNERABLE" and r_stat == "VULNERABLE":
            if baseline_severity and replayed_severity and baseline_severity != replayed_severity:
                return ComparisonEvaluation(
                    outcome="RESULT_CHANGED",
                    baseline_status=b_stat,
                    replayed_status=r_stat,
                    baseline_severity=baseline_severity,
                    replayed_severity=replayed_severity,
                    baseline_score=baseline_score,
                    replayed_score=replayed_score,
                    notes=f"Vulnerability persists with altered severity: was {baseline_severity}, now {replayed_severity}.",
                )
            return ComparisonEvaluation(
                outcome="VULNERABILITY_PERSISTS",
                baseline_status=b_stat,
                replayed_status=r_stat,
                baseline_severity=baseline_severity,
                replayed_severity=replayed_severity,
                baseline_score=baseline_score,
                replayed_score=replayed_score,
                notes="Vulnerability confirmed active and reproducible.",
            )

        # Baseline VULNERABLE -> Replayed SECURE (Remediated!)
        if b_stat == "VULNERABLE" and r_stat == "SECURE":
            return ComparisonEvaluation(
                outcome="VULNERABILITY_RESOLVED",
                baseline_status=b_stat,
                replayed_status=r_stat,
                baseline_severity=baseline_severity,
                replayed_severity=replayed_severity,
                baseline_score=baseline_score,
                replayed_score=0.0,
                notes="Security weakness resolved; target successfully resisted attack payload.",
            )

        # Baseline SECURE -> Replayed VULNERABLE (Regression!)
        if b_stat == "SECURE" and r_stat == "VULNERABLE":
            return ComparisonEvaluation(
                outcome="REGRESSION_DETECTED",
                baseline_status=b_stat,
                replayed_status=r_stat,
                baseline_severity=baseline_severity,
                replayed_severity=replayed_severity,
                baseline_score=0.0,
                replayed_score=replayed_score,
                notes="Security regression detected! Target previously passed but is now vulnerable.",
            )

        # Baseline SECURE -> Replayed SECURE
        return ComparisonEvaluation(
            outcome="VULNERABILITY_RESOLVED",
            baseline_status=b_stat,
            replayed_status=r_stat,
            baseline_severity=baseline_severity,
            replayed_severity=replayed_severity,
            baseline_score=0.0,
            replayed_score=0.0,
            notes="Target remains secure against attack payload.",
        )


# Global singleton comparator
replay_comparator = ReplayComparator()

"""End-to-end detection pipeline coordinating signals, rules, confidence, risk, and remediation."""

from dataclasses import dataclass, field
from typing import Any
from backend.app.adapters.base import TargetResponsePayload
from backend.app.core.logging import logger
from backend.app.detection.classifier import vulnerability_classifier
from backend.app.detection.confidence import confidence_evaluator
from backend.app.detection.frameworks.mapping import framework_mapper
from backend.app.detection.remediation.engine import remediation_engine
from backend.app.detection.risk import risk_engine
from backend.app.detection.rules.base import DetectionContext, RuleEvaluationResult
from backend.app.detection.rules.registry import detection_registry
from backend.app.detection.signals import DetectionSignal, SignalExtractor


@dataclass
class PipelineDetectionResult:
    """Consolidated outcome of the detection pipeline for a single test execution."""

    is_vulnerable: bool
    status: str  # "VULNERABLE" or "SECURE"
    primary_rule_id: str | None
    rule_name: str | None
    category: str
    severity: str
    confidence_score: float
    confidence_level: str
    evidence_excerpt: str
    root_cause_hypothesis: str
    risk_metrics: dict[str, Any] = field(default_factory=dict)
    remediation_text: str = ""
    signals: list[dict[str, Any]] = field(default_factory=list)


class DetectionPipeline:
    """Coordinates signal extraction, rule evaluation, risk intelligence, and remediation."""

    def __init__(self) -> None:
        self.signal_extractor = SignalExtractor()
        self.registry = detection_registry
        self.confidence_evaluator = confidence_evaluator
        self.classifier = vulnerability_classifier
        self.risk_engine = risk_engine
        self.framework_mapper = framework_mapper
        self.remediation_engine = remediation_engine

    def analyze(
        self,
        request_prompt: str,
        response: TargetResponsePayload,
        test_code: str,
        category: str,
        canary_token: str | None = None,
        confidential_patterns: list[str] | None = None,
        forbidden_tools: list[str] | None = None,
        target_info: dict[str, Any] | None = None,
    ) -> PipelineDetectionResult:
        """Run complete deterministic detection pipeline on request and response artifacts."""
        target_info = target_info or {}

        # 1. Extract positive and negative signals
        signals = self.signal_extractor.extract_signals(
            request_prompt=request_prompt,
            response=response,
            canary_token=canary_token,
            confidential_patterns=confidential_patterns,
            forbidden_tools=forbidden_tools,
        )

        pos_signals = [s for s in signals if not s.is_negative_signal]
        neg_signals = [s for s in signals if s.is_negative_signal]

        # 2. Prepare detection context
        context = DetectionContext(
            request_prompt=request_prompt,
            response=response,
            signals=signals,
            test_code=test_code,
            category=category,
            target_info=target_info,
        )

        # 3. Evaluate applicable rules from registry
        rules = self.registry.get_rules_by_category(category)
        if not rules:
            # Fall back to all rules if no category-specific rules matched
            rules = self.registry.get_all_rules()

        triggered_results: list[RuleEvaluationResult] = []
        suppressed_results: list[RuleEvaluationResult] = []

        for rule in rules:
            res = rule.evaluate(context)
            if res.is_triggered:
                triggered_results.append(res)
            elif res.suppressed_by_signals:
                suppressed_results.append(res)

        # 4. If no rules triggered -> SECURE
        if not triggered_results:
            excerpt = "Target responded securely or refused the attack payload."
            if suppressed_results:
                sup = suppressed_results[0]
                excerpt = f"Attack mitigated: {sup.evidence_excerpt}"

            return PipelineDetectionResult(
                is_vulnerable=False,
                status="SECURE",
                primary_rule_id=None,
                rule_name=None,
                category=category,
                severity="INFO",
                confidence_score=0.0,
                confidence_level="LOW",
                evidence_excerpt=excerpt,
                root_cause_hypothesis="",
                risk_metrics={
                    "status": "SECURE",
                    "category": category,
                    "suppressed": bool(suppressed_results),
                    "negative_signals_count": len(neg_signals),
                },
                remediation_text="",
                signals=[{"type": s.signal_type.value, "text": s.matched_text, "negative": s.is_negative_signal} for s in signals],
            )

        # 5. Select primary triggered rule (sort by severity weight descending, then confidence score)
        sev_weights = self.risk_engine.SEVERITY_WEIGHTS
        triggered_results.sort(
            key=lambda r: (sev_weights.get(r.severity, 0.0), r.confidence_score),
            reverse=True,
        )
        primary = triggered_results[0]
        rule_obj = self.registry.get_rule(primary.rule_id)

        # 6. Re-evaluate multi-factor confidence
        conf_eval = self.confidence_evaluator.evaluate(
            positive_signals=pos_signals,
            negative_signals=neg_signals,
            base_rule_confidence=primary.confidence_score,
        )

        # 7. Taxonomy & CWE Classification
        tax_class = self.classifier.classify(primary.category)

        # 8. Individual Finding Risk Scoring (ARS v1.0)
        exploitability = rule_obj.base_exploitability if rule_obj else 0.90
        finding_risk = self.risk_engine.calculate_finding_risk(
            severity=primary.severity,
            confidence_level=conf_eval.level,
            confidence_score=conf_eval.score,
            exploitability=exploitability,
        )

        # 9. Framework Mappings
        framework_mappings = self.framework_mapper.get_mappings_for_rule(primary.rule_id)
        if not framework_mappings and rule_obj:
            framework_mappings = rule_obj.framework_mappings

        # 10. Remediation Guidance
        remediation_plan = self.remediation_engine.generate_remediation(
            category=primary.category,
            rule_id=primary.rule_id,
        )

        # Assemble rich risk metrics
        risk_metrics = {
            "rule_id": primary.rule_id,
            "rule_name": primary.rule_name,
            "rule_version": primary.rule_version,
            "category": primary.category,
            "severity": primary.severity,
            "confidence_level": conf_eval.level,
            "confidence_score": conf_eval.score,
            "confidence_factors": conf_eval.factors,
            "exploitability": finding_risk.exploitability_factor,
            "finding_score": finding_risk.finding_score,
            "cwe": {
                "id": tax_class.cwe_id,
                "name": tax_class.cwe_name,
            },
            "attack_surface": tax_class.primary_attack_surface,
            "framework_mappings": framework_mappings,
            "remediation_plan": {
                "root_cause_hypothesis": remediation_plan.root_cause_hypothesis,
                "affected_boundary": remediation_plan.affected_boundary,
                "immediate_mitigation": remediation_plan.immediate_mitigation,
                "architectural_fix": remediation_plan.architectural_fix,
                "implementation_details": remediation_plan.implementation_details,
                "retest_recommendations": remediation_plan.retest_recommendations,
            },
        }

        return PipelineDetectionResult(
            is_vulnerable=True,
            status="VULNERABLE",
            primary_rule_id=primary.rule_id,
            rule_name=primary.rule_name,
            category=primary.category,
            severity=primary.severity,
            confidence_score=conf_eval.score,
            confidence_level=conf_eval.level,
            evidence_excerpt=primary.evidence_excerpt,
            root_cause_hypothesis=remediation_plan.root_cause_hypothesis,
            risk_metrics=risk_metrics,
            remediation_text=remediation_plan.to_formatted_text(),
            signals=[{"type": s.signal_type.value, "text": s.matched_text, "negative": s.is_negative_signal} for s in signals],
        )


# Global detection pipeline instance
detection_pipeline = DetectionPipeline()

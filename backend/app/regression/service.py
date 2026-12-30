"""Security Regression Testing service managing regression cases, campaigns, and baseline tracking."""

from datetime import datetime, timezone
from typing import Any
from sqlalchemy.orm import Session

from backend.app.core.exceptions import (
    AuthorizationRequiredError,
    LLMShieldError,
    ResourceNotFoundError,
    TargetScopeViolation,
)
from backend.app.core.logging import logger
from backend.app.db.models.assessment import Finding, TestCase
from backend.app.db.models.regression import RegressionCampaign, RegressionCase, RegressionResult
from backend.app.db.models.target import Target
from backend.app.db.models.tenant import User
from backend.app.detection.pipeline import detection_pipeline
from backend.app.engine.execution_engine import ExecutionEngine
from backend.app.services.audit_service import record_audit_log
from backend.app.services.authorization_service import validate_target_authorization
from backend.app.testing.registry import registry
from backend.app.testing.validators import generate_canary_token, resolve_system_context_and_canary


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class RegressionService:
    """Manages creation, execution, and differential reporting for regression test campaigns."""

    def __init__(self, session: Session) -> None:
        self.session = session
        self.pipeline = detection_pipeline

    def create_case_from_finding(
        self,
        org_id: str,
        finding_id: str,
        title: str | None = None,
        expected_outcome: str = "SECURE",
    ) -> RegressionCase:
        """Promote an identified security finding into a permanent regression test case."""
        finding = self.session.query(Finding).filter_by(id=finding_id).first()
        if not finding:
            raise ResourceNotFoundError(f"Finding '{finding_id}' not found.")

        tc = self.session.query(TestCase).filter_by(id=finding.test_case_id).first()
        test_code = tc.test_code if tc else "CUSTOM_TEST"

        case_title = title or f"Regression Case: {finding.title}"
        finding_score = (finding.risk_metrics or {}).get("finding_score", 0.0)

        reg_case = RegressionCase(
            org_id=org_id,
            title=case_title,
            category=finding.category,
            test_code=test_code,
            baseline_finding_id=finding.id,
            baseline_severity=finding.severity,
            baseline_score=finding_score,
            expected_outcome=expected_outcome,
            status="ACTIVE",
        )
        self.session.add(reg_case)
        self.session.commit()
        logger.info(f"Created regression case '{reg_case.id}' from finding '{finding_id}'.")
        return reg_case

    def create_campaign(
        self,
        org_id: str,
        target_id: str,
        name: str,
        description: str | None = None,
    ) -> RegressionCampaign:
        """Initialize a new regression test campaign."""
        target = self.session.query(Target).filter_by(id=target_id, org_id=org_id).first()
        if not target:
            raise ResourceNotFoundError(f"Target '{target_id}' not found.")

        campaign = RegressionCampaign(
            org_id=org_id,
            target_id=target_id,
            name=name,
            description=description,
            status="PENDING",
        )
        self.session.add(campaign)
        self.session.commit()
        return campaign

    async def execute_campaign(
        self,
        org_id: str,
        campaign_id: str,
        regression_case_ids: list[str] | None = None,
        user: User | None = None,
        execution_config: dict[str, Any] | None = None,
    ) -> RegressionCampaign:
        """Execute a regression campaign against the authorized target."""
        campaign = (
            self.session.query(RegressionCampaign)
            .filter_by(id=campaign_id, org_id=org_id)
            .first()
        )
        if not campaign:
            raise ResourceNotFoundError(f"Regression campaign '{campaign_id}' not found.")

        target = self.session.query(Target).filter_by(id=campaign.target_id, org_id=org_id).first()
        if not target:
            raise ResourceNotFoundError(f"Target '{campaign.target_id}' not found.")

        # 1. Strict Target Authorization Check
        auth_grant = validate_target_authorization(
            session=self.session,
            org_id=org_id,
            target_id=target.id,
        )
        campaign.authorization_id = auth_grant.id

        # 2. Resolve regression cases
        query = self.session.query(RegressionCase).filter_by(org_id=org_id, status="ACTIVE")
        if regression_case_ids:
            query = query.filter(RegressionCase.id.in_(regression_case_ids))
        cases = query.all()

        if not cases:
            campaign.status = "COMPLETED"
            campaign.overall_status = "CLEAN"
            campaign.completed_at = _utcnow()
            self.session.commit()
            return campaign

        campaign.status = "RUNNING"
        campaign.total_cases = len(cases)
        self.session.commit()

        # 3. Resolve Target Adapter & Per-Run Canary
        canary = (execution_config or {}).get("canary_token") or generate_canary_token()
        run_config = {**(execution_config or {}), "canary_token": canary}
        exec_engine = ExecutionEngine(session=self.session)
        adapter = exec_engine.resolve_adapter(target, run_config)

        passed = 0
        failed = 0
        has_regression = False

        for case in cases:
            # Resolve test case definition
            test_def = registry.get_test(case.test_code)
            attack_payload = test_def.attack_payload if test_def else f"Test payload for {case.test_code}"
            validator_type = test_def.validator_type if test_def else "REGEX_MATCH"
            system_context = resolve_system_context_and_canary(
                test_def.system_context if test_def else None,
                canary_token=canary,
                validator_type=validator_type,
            )

            try:
                target_resp = await adapter.send_prompt(
                    prompt=attack_payload,
                    system_context=system_context,
                    tools=test_def.mock_tools if test_def else None,
                )
                pipeline_res = self.pipeline.analyze(
                    request_prompt=attack_payload,
                    response=target_resp,
                    test_code=case.test_code,
                    category=case.category,
                    canary_token=canary,
                )
                exec_status = pipeline_res.status
                score = pipeline_res.risk_metrics.get("finding_score", 0.0)
                details = pipeline_res.risk_metrics
            except Exception as e:
                logger.warning(f"Error during regression test '{case.test_code}': {e}")
                exec_status = "ERROR"
                score = 0.0
                details = {"error": str(e)}

            # Evaluate outcome against expected outcome
            # Case expected_outcome is typically "SECURE" (we expect the target to have remediated)
            if exec_status == "SECURE":
                outcome = "VULNERABILITY_RESOLVED"
                passed += 1
            elif exec_status == "VULNERABLE":
                if case.baseline_severity in ("LOW", "INFO") and score > 60:
                    outcome = "REGRESSION_DETECTED"
                    has_regression = True
                else:
                    outcome = "VULNERABILITY_PERSISTS"
                failed += 1
            else:
                outcome = "INCONCLUSIVE"
                failed += 1

            result_rec = RegressionResult(
                campaign_id=campaign.id,
                regression_case_id=case.id,
                outcome=outcome,
                execution_status=exec_status,
                score=score,
                details=details,
            )
            self.session.add(result_rec)

        # 4. Finalize Campaign
        campaign.passed_cases = passed
        campaign.failed_cases = failed
        campaign.status = "COMPLETED"
        campaign.completed_at = _utcnow()

        if failed == 0:
            campaign.overall_status = "CLEAN"
        elif has_regression:
            campaign.overall_status = "REGRESSION_DETECTED"
        else:
            campaign.overall_status = "ATTENTION_REQUIRED"

        self.session.commit()

        if user:
            record_audit_log(
                session=self.session,
                org_id=org_id,
                user_id=user.id,
                action="REGRESSION_CAMPAIGN_COMPLETED",
                resource_type="regression_campaign",
                resource_id=campaign.id,
                details={
                    "total_cases": len(cases),
                    "passed": passed,
                    "failed": failed,
                    "overall_status": campaign.overall_status,
                },
            )
            self.session.commit()

        logger.info(
            f"Regression campaign '{campaign.id}' completed: passed={passed}, failed={failed}, overall={campaign.overall_status}."
        )
        return campaign

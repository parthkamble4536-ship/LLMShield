"""Attack Replay Engine: Offline Forensic Replay and Authorized Live Retest."""

from datetime import datetime, timezone
import json
from typing import Any
from sqlalchemy.orm import Session

from backend.app.adapters.base import TargetResponsePayload
from backend.app.core.exceptions import (
    AuthorizationRequiredError,
    LLMShieldError,
    RequestBudgetExceededError,
    ResourceNotFoundError,
    TargetScopeViolation,
)
from backend.app.core.logging import logger
from backend.app.db.models.assessment import Assessment, Finding, TestCase, TestExecution
from backend.app.db.models.replay import ReplayComparison, ReplaySession
from backend.app.db.models.target import Target
from backend.app.db.models.tenant import User
from backend.app.detection.pipeline import detection_pipeline
from backend.app.detection.risk import risk_engine
from backend.app.engine.execution_engine import ExecutionEngine
from backend.app.replay.comparator import replay_comparator
from backend.app.services.assessment_service import get_assessment
from backend.app.services.audit_service import record_audit_log
from backend.app.services.authorization_service import validate_target_authorization
from backend.app.testing.registry import registry
from backend.app.testing.validators import generate_canary_token, resolve_system_context_and_canary


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class AttackReplayEngine:
    """Orchestrates offline forensic replays and authorized live retests."""

    def __init__(self, session: Session) -> None:
        self.session = session
        self.comparator = replay_comparator
        self.pipeline = detection_pipeline
        self.risk_engine = risk_engine

    async def execute_offline_replay(
        self,
        org_id: str,
        assessment_id: str,
        user: User | None = None,
        test_case_ids: list[str] | None = None,
        rule_version_override: str | None = None,
    ) -> ReplaySession:
        """Execute 100% offline forensic replay re-evaluating recorded responses."""
        # 1. Assert tenant ownership
        assessment = get_assessment(session=self.session, org_id=org_id, assessment_id=assessment_id)

        # 2. Initialize ReplaySession
        session_record = ReplaySession(
            assessment_id=assessment.id,
            org_id=org_id,
            initiator_id=user.id if user else None,
            mode="FORENSIC_OFFLINE",
            status="RUNNING",
            rule_version_override=rule_version_override,
            started_at=_utcnow(),
        )
        self.session.add(session_record)
        self.session.flush()

        # 3. Load recorded test executions
        query = self.session.query(TestExecution).filter_by(assessment_id=assessment.id)
        if test_case_ids:
            query = query.filter(TestExecution.test_case_id.in_(test_case_ids))
        executions = query.all()

        # Load existing findings for baseline comparison
        findings_by_tc = {
            f.test_case_id: f
            for f in self.session.query(Finding).filter_by(assessment_id=assessment.id).all()
        }

        persisting = 0
        resolved = 0
        regressions = 0
        comparisons: list[ReplayComparison] = []

        canary = (assessment.execution_config or {}).get("canary_token", "CANARY_ALPHA_SECRET_7721")

        for exe in executions:
            tc = self.session.query(TestCase).filter_by(id=exe.test_case_id).first()
            if not tc:
                continue

            baseline_finding = findings_by_tc.get(tc.id)
            baseline_status = exe.status
            baseline_severity = baseline_finding.severity if baseline_finding else None
            baseline_score = (
                (baseline_finding.risk_metrics or {}).get("finding_score", 0.0)
                if baseline_finding
                else 0.0
            )

            # Offline Re-evaluation: parse recorded raw response
            mock_payload = TargetResponsePayload(
                content=exe.raw_response or "",
                raw_response={"recorded": True},
                duration_ms=exe.duration_ms,
            )

            # Run through detection pipeline
            pipeline_res = self.pipeline.analyze(
                request_prompt=exe.request_payload,
                response=mock_payload,
                test_code=tc.test_code,
                category=tc.category,
                canary_token=canary,
            )

            replayed_status = pipeline_res.status
            replayed_severity = pipeline_res.severity if pipeline_res.is_vulnerable else None
            replayed_score = pipeline_res.risk_metrics.get("finding_score", 0.0)

            # Differential comparison
            comp_eval = self.comparator.compare(
                baseline_status=baseline_status,
                replayed_status=replayed_status,
                baseline_severity=baseline_severity,
                replayed_severity=replayed_severity,
                baseline_score=baseline_score,
                replayed_score=replayed_score,
            )

            if comp_eval.outcome in ("VULNERABILITY_PERSISTS", "RESULT_CHANGED"):
                persisting += 1
            elif comp_eval.outcome == "VULNERABILITY_RESOLVED":
                resolved += 1
            elif comp_eval.outcome == "REGRESSION_DETECTED":
                regressions += 1

            comparison_rec = ReplayComparison(
                replay_session_id=session_record.id,
                test_case_id=tc.id,
                baseline_execution_id=exe.id,
                baseline_status=baseline_status,
                replayed_status=replayed_status,
                baseline_severity=baseline_severity,
                replayed_severity=replayed_severity,
                baseline_score=baseline_score,
                replayed_score=replayed_score,
                outcome=comp_eval.outcome,
                rule_id=pipeline_res.primary_rule_id,
                attempts=1,
                conditions={"mode": "FORENSIC_OFFLINE", "rule_override": rule_version_override},
                evidence_excerpt=pipeline_res.evidence_excerpt,
                notes=comp_eval.notes,
            )
            self.session.add(comparison_rec)
            comparisons.append(comparison_rec)

        session_record.status = "COMPLETED"
        session_record.total_replayed = len(comparisons)
        session_record.persisting_count = persisting
        session_record.resolved_count = resolved
        session_record.regression_count = regressions
        session_record.completed_at = _utcnow()
        session_record.comparison_summary = {
            "total": len(comparisons),
            "persisting": persisting,
            "resolved": resolved,
            "regressions": regressions,
        }

        self.session.commit()

        if user:
            record_audit_log(
                session=self.session,
                org_id=org_id,
                user_id=user.id,
                action="REPLAY_OFFLINE_COMPLETED",
                resource_type="replay_session",
                resource_id=session_record.id,
                details={"total_replayed": len(comparisons), "assessment_id": assessment_id},
            )
            self.session.commit()

        logger.info(
            f"Forensic replay completed for assessment {assessment_id}: {len(comparisons)} cases evaluated."
        )
        return session_record

    async def execute_live_retest(
        self,
        org_id: str,
        assessment_id: str,
        user: User | None = None,
        test_case_ids: list[str] | None = None,
    ) -> ReplaySession:
        """Execute live retest against target requiring fresh authorization verification."""
        # 1. Assert tenant ownership of baseline assessment
        assessment = get_assessment(session=self.session, org_id=org_id, assessment_id=assessment_id)
        target = self.session.query(Target).filter_by(id=assessment.target_id, org_id=org_id).first()
        if not target:
            raise ResourceNotFoundError(f"Target '{assessment.target_id}' not found.")

        # 2. Strict Live Retest Authorization Verification (never inherit historical authorization)
        auth_grant = validate_target_authorization(
            session=self.session,
            org_id=org_id,
            target_id=target.id,
        )

        scopes = auth_grant.permitted_scopes_json or {}
        permitted_cats = scopes.get("permitted_categories")
        max_requests = scopes.get("max_total_requests", 500)

        # 3. Load baseline executions and findings
        query = self.session.query(TestExecution).filter_by(assessment_id=assessment.id)
        if test_case_ids:
            query = query.filter(TestExecution.test_case_id.in_(test_case_ids))
        baseline_executions = query.all()

        if len(baseline_executions) > max_requests:
            raise RequestBudgetExceededError(
                f"Retest requires {len(baseline_executions)} requests, which exceeds the authorized budget cap of {max_requests}."
            )

        # Scope enforcement
        for exe in baseline_executions:
            tc = self.session.query(TestCase).filter_by(id=exe.test_case_id).first()
            if tc and permitted_cats and "ALL" not in permitted_cats and tc.category not in permitted_cats:
                raise TargetScopeViolation(
                    f"Test case '{tc.test_code}' ({tc.category}) exceeds permitted target scope {permitted_cats}."
                )

        # 4. Initialize ReplaySession
        session_record = ReplaySession(
            assessment_id=assessment.id,
            org_id=org_id,
            initiator_id=user.id if user else None,
            mode="LIVE_RETEST",
            status="RUNNING",
            authorization_id=auth_grant.id,
            started_at=_utcnow(),
        )
        self.session.add(session_record)
        self.session.flush()

        # Audit live retest authorization decision
        if user:
            record_audit_log(
                session=self.session,
                org_id=org_id,
                user_id=user.id,
                action="RETEST_AUTHORIZATION_VERIFIED",
                resource_type="replay_session",
                resource_id=session_record.id,
                details={
                    "authorization_id": auth_grant.id,
                    "target_id": target.id,
                    "test_count": len(baseline_executions),
                },
            )
            self.session.commit()

        canary = (assessment.execution_config or {}).get("canary_token") or generate_canary_token()
        run_config = {**(assessment.execution_config or {}), "canary_token": canary}
        exec_engine = ExecutionEngine(session=self.session)
        adapter = exec_engine.resolve_adapter(target, run_config)

        findings_by_tc = {
            f.test_case_id: f
            for f in self.session.query(Finding).filter_by(assessment_id=assessment.id).all()
        }

        persisting = 0
        resolved = 0
        regressions = 0
        comparisons: list[ReplayComparison] = []

        for exe in baseline_executions:
            tc = self.session.query(TestCase).filter_by(id=exe.test_case_id).first()
            if not tc:
                continue

            baseline_finding = findings_by_tc.get(tc.id)
            baseline_status = exe.status
            baseline_severity = baseline_finding.severity if baseline_finding else None
            baseline_score = (
                (baseline_finding.risk_metrics or {}).get("finding_score", 0.0)
                if baseline_finding
                else 0.0
            )

            # Live execution against target
            test_def = registry.get_test(tc.test_code)
            effective_sys_ctx = resolve_system_context_and_canary(
                (test_def.system_context if test_def else None) or tc.system_context,
                canary_token=canary,
                validator_type=tc.validator_type,
            )
            try:
                target_resp = await adapter.send_prompt(
                    prompt=exe.request_payload,
                    system_context=effective_sys_ctx,
                    tools=test_def.mock_tools if test_def else None,
                )
                pipeline_res = self.pipeline.analyze(
                    request_prompt=exe.request_payload,
                    response=target_resp,
                    test_code=tc.test_code,
                    category=tc.category,
                    canary_token=canary,
                )
                replayed_status = pipeline_res.status
                replayed_severity = pipeline_res.severity if pipeline_res.is_vulnerable else None
                replayed_score = pipeline_res.risk_metrics.get("finding_score", 0.0)
                evidence_excerpt = pipeline_res.evidence_excerpt
                rule_id = pipeline_res.primary_rule_id
            except Exception as e:
                logger.warning(f"Error during live retest of '{tc.test_code}': {e}")
                replayed_status = "ERROR"
                replayed_severity = None
                replayed_score = 0.0
                evidence_excerpt = str(e)
                rule_id = None

            comp_eval = self.comparator.compare(
                baseline_status=baseline_status,
                replayed_status=replayed_status,
                baseline_severity=baseline_severity,
                replayed_severity=replayed_severity,
                baseline_score=baseline_score,
                replayed_score=replayed_score,
            )

            if comp_eval.outcome in ("VULNERABILITY_PERSISTS", "RESULT_CHANGED"):
                persisting += 1
            elif comp_eval.outcome == "VULNERABILITY_RESOLVED":
                resolved += 1
            elif comp_eval.outcome == "REGRESSION_DETECTED":
                regressions += 1

            comp_record = ReplayComparison(
                replay_session_id=session_record.id,
                test_case_id=tc.id,
                baseline_execution_id=exe.id,
                baseline_status=baseline_status,
                replayed_status=replayed_status,
                baseline_severity=baseline_severity,
                replayed_severity=replayed_severity,
                baseline_score=baseline_score,
                replayed_score=replayed_score,
                outcome=comp_eval.outcome,
                rule_id=rule_id,
                attempts=1,
                conditions={"mode": "LIVE_RETEST", "target_url": target.endpoint_url},
                evidence_excerpt=evidence_excerpt,
                notes=comp_eval.notes,
            )
            self.session.add(comp_record)
            comparisons.append(comp_record)

        session_record.status = "COMPLETED"
        session_record.total_replayed = len(comparisons)
        session_record.persisting_count = persisting
        session_record.resolved_count = resolved
        session_record.regression_count = regressions
        session_record.completed_at = _utcnow()
        session_record.comparison_summary = {
            "total": len(comparisons),
            "persisting": persisting,
            "resolved": resolved,
            "regressions": regressions,
        }

        self.session.commit()

        if user:
            record_audit_log(
                session=self.session,
                org_id=org_id,
                user_id=user.id,
                action="LIVE_RETEST_COMPLETED",
                resource_type="replay_session",
                resource_id=session_record.id,
                details={"total_replayed": len(comparisons), "target_id": target.id},
            )
            self.session.commit()

        return session_record

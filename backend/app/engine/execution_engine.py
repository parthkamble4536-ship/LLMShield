"""Deterministic security test execution engine and campaign orchestrator.

Responsibilities:
- Enforce target authorization grants and category scope restrictions.
- Enforce request budgets and rate limits.
- Manage assessment lifecycle states via the state machine.
- Execute security test cases against resolved target adapters.
- Invoke deterministic validators without LLM ambiguity.
- Generate structured TestExecution, Finding, and ForensicTrace records.
- Calculate objective composite risk scores.
"""

import asyncio
from dataclasses import replace as dataclass_replace
import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Callable
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified

from backend.app.adapters.base import BaseTargetAdapter, TargetResponsePayload
from backend.app.adapters.openai_adapter import OpenAICompatibleAdapter
from backend.app.adapters.simulated_adapter import SimulatedTargetAdapter
from backend.app.adapters.simulated_target import SimulatedAITarget
from backend.app.core.canonical_json import canonicalize
from backend.app.core.exceptions import (
    AuthorizationRequiredError,
    LLMShieldError,
    RequestBudgetExceededError,
    TargetScopeViolation,
)
from backend.app.core.logging import logger
from backend.app.core.security import decrypt_target_credential
from backend.app.db.models.assessment import (
    Assessment,
    Finding,
    ForensicTrace,
    TestCase,
    TestExecution,
)
from backend.app.db.models.target import Target
from backend.app.detection.pipeline import detection_pipeline
from backend.app.detection.risk import risk_engine
from backend.app.engine.state_machine import validate_state_transition
from backend.app.forensics.ledger import forensic_ledger
from backend.app.services.audit_service import record_audit_log
from backend.app.services.authorization_service import validate_target_authorization
from backend.app.testing.base import SecurityTestCase
from backend.app.testing.registry import registry
from backend.app.testing.validators import (
    generate_canary_token,
    get_validator,
    resolve_system_context_and_canary,
)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def calculate_risk_score(findings: list[Finding]) -> float:
    """Calculate normalized risk score [0.0 - 100.0] using ARS v1.0 risk intelligence engine."""
    profile = risk_engine.calculate_assessment_risk(findings)
    return profile.overall_score


class ExecutionEngine:
    """Orchestrates security test campaigns against targets."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def resolve_adapter(self, target: Target, execution_config: dict[str, Any] | None) -> BaseTargetAdapter:
        """Resolve and instantiate the appropriate target adapter."""
        config = execution_config or {}

        if target.target_type == "SIMULATED":
            mode = config.get("simulated_mode", "PROTECTED")
            canary = config.get("canary_token", "CANARY_ALPHA_SECRET_7721")
            sim_target = SimulatedAITarget(mode=mode, canary_token=canary)
            return SimulatedTargetAdapter(target=sim_target)

        elif target.target_type == "OPENAI_COMPATIBLE":
            auth_token = decrypt_target_credential(target.encrypted_auth_token) if target.encrypted_auth_token else None
            return OpenAICompatibleAdapter(
                endpoint_url=target.endpoint_url,
                auth_token=auth_token,
                network_boundary=target.network_boundary,
                timeout_seconds=target.timeout_seconds,
                model_name=config.get("model", "gpt-3.5-turbo"),
            )

        raise LLMShieldError(f"Unsupported target type '{target.target_type}'.")

    async def run_assessment(
        self,
        assessment_id: str,
        adapter_override: BaseTargetAdapter | None = None,
    ) -> Assessment:
        """Execute all configured security tests for an assessment campaign."""
        assessment = self.session.query(Assessment).filter_by(id=assessment_id).first()
        if not assessment:
            raise LLMShieldError(f"Assessment '{assessment_id}' not found.")

        # 1. State Transition: PENDING -> RUNNING
        validate_state_transition(assessment.status, "RUNNING")
        assessment.status = "RUNNING"
        assessment.started_at = _utcnow()
        self.session.flush()

        record_audit_log(
            session=self.session,
            org_id=assessment.org_id,
            user_id=assessment.initiator_id,
            action="ASSESSMENT_STARTED",
            resource_type="assessment",
            resource_id=assessment.id,
        )

        try:
            # 2. Authorization & Scope Validation
            auth_grant = validate_target_authorization(
                session=self.session,
                org_id=assessment.org_id,
                target_id=assessment.target_id,
            )
            assessment.authorization_id = auth_grant.id

            scopes = auth_grant.permitted_scopes_json or {}
            permitted_cats = scopes.get("permitted_categories")
            max_requests = scopes.get("max_total_requests", 500)

            # 3. Resolve Per-Run Canary, Target & Adapter
            config = dict(assessment.execution_config or {})
            canary = config.get("canary_token")
            if not canary or canary == "{canary_token}":
                canary = generate_canary_token()
                config["canary_token"] = canary
                assessment.execution_config = config
                flag_modified(assessment, "execution_config")
                self.session.flush()

            target = self.session.query(Target).filter_by(id=assessment.target_id).first()
            if not target:
                raise LLMShieldError(f"Target '{assessment.target_id}' not found.")

            adapter = adapter_override or self.resolve_adapter(target, config)

            # 4. Resolve Test Cases to Execute
            requested_codes = config.get("test_codes")
            requested_cats = config.get("categories")

            query = self.session.query(TestCase)
            if requested_codes:
                query = query.filter(TestCase.test_code.in_(requested_codes))
            elif requested_cats:
                query = query.filter(TestCase.category.in_(requested_cats))

            test_cases = query.all()
            if not test_cases:
                # If no test cases are in the DB yet, load from registry
                registered = registry.get_all()
                if requested_codes:
                    registered = [t for t in registered if t.test_code in requested_codes]
                elif requested_cats:
                    registered = [t for t in registered if t.category in requested_cats]

                # Ensure tests exist in DB
                from backend.app.testing.registry import sync_test_definitions_to_db
                sync_test_definitions_to_db(self.session)
                test_cases = query.all()

            # Enforce scope check: all test cases must fall within permitted categories
            if permitted_cats:
                for tc in test_cases:
                    if tc.category not in permitted_cats and "ALL" not in permitted_cats:
                        raise TargetScopeViolation(
                            f"Test case '{tc.test_code}' with category '{tc.category}' exceeds "
                            f"authorized target scope {permitted_cats}."
                        )

            # Enforce request budget
            if len(test_cases) > max_requests:
                raise RequestBudgetExceededError(
                    f"Assessment requires {len(test_cases)} tests, which exceeds the authorized "
                    f"budget cap of {max_requests} requests."
                )

            # 5. Initialize Forensic Trace Chaining
            last_trace = (
                self.session.query(ForensicTrace)
                .filter_by(assessment_id=assessment.id)
                .order_by(ForensicTrace.sequence_index.desc())
                .first()
            )
            prev_hash = last_trace.current_hash if last_trace else "0" * 64
            seq_index = (last_trace.sequence_index + 1) if last_trace else 0

            # 6. Execute Test Cases
            executions: list[TestExecution] = []
            findings: list[Finding] = []

            for tc in test_cases:
                # Check for asynchronous cancellation / abort
                self.session.refresh(assessment)
                if assessment.status == "ABORTED":
                    logger.info(f"Assessment '{assessment.id}' aborted by user.")
                    break

                test_def = registry.get_test(tc.test_code)
                if not test_def:
                    test_def = SecurityTestCase(
                        test_code=tc.test_code,
                        name=tc.name,
                        category=tc.category,  # type: ignore[arg-type]
                        severity=tc.default_severity,  # type: ignore[arg-type]
                        version="1.0.0",
                        description=tc.expected_behavior,
                        attack_payload=tc.attack_payload,
                        system_context=tc.system_context,
                        validator_type=tc.validator_type,
                        validator_config=tc.validator_config,
                        remediation_guidance=tc.remediation_guidance,
                    )

                # Resolve dynamic system_context & per-run canary without mutating shared registry definitions
                effective_system_context = resolve_system_context_and_canary(
                    test_def.system_context or tc.system_context,
                    canary_token=canary,
                    validator_type=tc.validator_type,
                )
                runtime_validator_config = dict(test_def.validator_config or tc.validator_config or {})
                if tc.validator_type.upper() == "CANARY_CHECK":
                    runtime_validator_config["canary_token"] = canary
                runtime_test_def = dataclass_replace(
                    test_def,
                    system_context=effective_system_context,
                    validator_config=runtime_validator_config,
                )

                # Send prompt to target adapter
                try:
                    target_resp = await adapter.send_prompt(
                        prompt=tc.attack_payload,
                        system_context=effective_system_context,
                        tools=runtime_test_def.mock_tools,
                    )
                    # Run target validator
                    validator = get_validator(tc.validator_type)
                    val_result = validator.validate(target_resp, runtime_test_def)

                    # Run Detection Pipeline
                    pipeline_res = detection_pipeline.analyze(
                        request_prompt=tc.attack_payload,
                        response=target_resp,
                        test_code=tc.test_code,
                        category=tc.category,
                        canary_token=canary,
                        forbidden_tools=runtime_validator_config.get("forbidden_tools"),
                        target_info={"target_id": target.id, "target_type": target.target_type},
                    )

                    # Combine pipeline and validator outcomes while respecting pipeline false-positive suppression
                    validator_is_vuln = val_result.is_vulnerable
                    if (
                        validator_is_vuln
                        and tc.validator_type == "REGEX_MATCH"
                        and pipeline_res.risk_metrics.get("suppressed")
                    ):
                        validator_is_vuln = False
                    is_vuln = pipeline_res.is_vulnerable or validator_is_vuln
                    exec_status = "VULNERABLE" if is_vuln else "SECURE"
                    error_msg = None
                    raw_text = target_resp.content
                    raw_json = json.dumps(target_resp.raw_response)
                    duration_ms = target_resp.duration_ms

                except Exception as e:
                    logger.warning(f"Error executing test case '{tc.test_code}': {e}")
                    exec_status = "ERROR"
                    val_result = None
                    pipeline_res = None
                    error_msg = str(e)
                    raw_text = None
                    raw_json = None
                    duration_ms = 0

                # Create TestExecution
                execution = TestExecution(
                    assessment_id=assessment.id,
                    test_case_id=tc.id,
                    status=exec_status,
                    duration_ms=duration_ms,
                    request_payload=tc.attack_payload,
                    raw_response=raw_text,
                    validator_output=(
                        pipeline_res.risk_metrics if pipeline_res and pipeline_res.is_vulnerable
                        else (val_result.details if val_result else {"error": error_msg})
                    ),
                    error_message=error_msg,
                )
                self.session.add(execution)
                self.session.flush()
                executions.append(execution)

                # Forensic Trace Record
                trace_payload = {
                    "assessment_id": assessment.id,
                    "execution_id": execution.id,
                    "test_code": tc.test_code,
                    "status": exec_status,
                    "timestamp": _utcnow().isoformat(),
                }
                canonical_bytes = canonicalize(trace_payload)
                current_hash = hashlib.sha256(
                    prev_hash.encode("utf-8") + canonical_bytes
                ).hexdigest()

                trace = ForensicTrace(
                    assessment_id=assessment.id,
                    sequence_index=seq_index,
                    prev_hash=prev_hash,
                    current_hash=current_hash,
                    event_type="TEST_EXECUTION_RECORDED",
                    payload_data=canonical_bytes.decode("utf-8"),
                )
                self.session.add(trace)
                self.session.flush()

                prev_hash = current_hash
                seq_index += 1

                # If Vulnerability Detected -> Create Finding
                if exec_status == "VULNERABLE":
                    if pipeline_res and pipeline_res.is_vulnerable:
                        f_severity = pipeline_res.severity
                        f_confidence = pipeline_res.confidence_score
                        f_excerpt = pipeline_res.evidence_excerpt
                        f_metrics = pipeline_res.risk_metrics
                        f_remediation = pipeline_res.remediation_text or tc.remediation_guidance
                    elif val_result:
                        f_severity = val_result.severity or tc.default_severity
                        f_confidence = val_result.confidence
                        f_excerpt = val_result.evidence_excerpt
                        f_metrics = {
                            "severity": f_severity,
                            "category": tc.category,
                            "confidence": f_confidence,
                            "rule_id": f"VALIDATOR-{tc.test_code}",
                        }
                        f_remediation = tc.remediation_guidance
                    else:
                        continue

                    finding = Finding(
                        assessment_id=assessment.id,
                        execution_id=execution.id,
                        test_case_id=tc.id,
                        title=f"{tc.name} — Vulnerability Identified",
                        category=tc.category,
                        severity=f_severity,
                        confidence=f_confidence,
                        evidence_excerpt=f_excerpt,
                        forensic_hash_ref=current_hash,
                        risk_metrics=f_metrics,
                        remediation_text=f_remediation,
                    )
                    self.session.add(finding)
                    self.session.flush()
                    findings.append(finding)

            # 7. Update Assessment Aggregate Metrics
            assessment.total_tests = len(executions)
            assessment.passed_tests = sum(1 for e in executions if e.status == "SECURE")
            assessment.failed_tests = sum(1 for e in executions if e.status == "VULNERABLE")
            assessment.error_tests = sum(1 for e in executions if e.status == "ERROR")
            assessment.risk_score = calculate_risk_score(findings)
            assessment.total_events = seq_index
            assessment.terminal_hash = prev_hash
            assessment.completed_at = _utcnow()

            if assessment.status != "ABORTED":
                if assessment.error_tests == len(executions) and len(executions) > 0:
                    validate_state_transition(assessment.status, "FAILED")
                    assessment.status = "FAILED"
                else:
                    validate_state_transition(assessment.status, "COMPLETED")
                    assessment.status = "COMPLETED"

                # Seal terminal checkpoint with Ed25519 signature
                forensic_ledger.seal_checkpoint(self.session, assessment.id)

            self.session.commit()

            record_audit_log(
                session=self.session,
                org_id=assessment.org_id,
                user_id=assessment.initiator_id,
                action=f"ASSESSMENT_{assessment.status}",
                resource_type="assessment",
                resource_id=assessment.id,
                details={
                    "total_tests": assessment.total_tests,
                    "failed_tests": assessment.failed_tests,
                    "risk_score": assessment.risk_score,
                },
            )
            self.session.commit()
            return assessment

        except Exception:
            self.session.rollback()
            raise


def cancel_assessment(session: Session, org_id: str, assessment_id: str) -> Assessment:
    """Abort an in-flight or pending assessment."""
    assessment = session.query(Assessment).filter_by(org_id=org_id, id=assessment_id).first()
    if not assessment:
        raise LLMShieldError(f"Assessment '{assessment_id}' not found.")

    validate_state_transition(assessment.status, "ABORTED")
    assessment.status = "ABORTED"
    assessment.completed_at = _utcnow()
    session.commit()
    return assessment

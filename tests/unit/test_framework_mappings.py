"""Unit tests for Framework Mappings: OWASP LLM 2025, MITRE ATLAS, and NIST AI RMF."""

import pytest
from backend.app.db.models.assessment import Finding
from backend.app.detection.frameworks.mapping import FrameworkMappingService, framework_mapper


def test_framework_catalog_lookups():
    """Verify framework catalogs contain expected standard controls."""
    service = FrameworkMappingService()

    # OWASP LLM 2025
    owasp_prompt_inj = service.get_control("OWASP_LLM_TOP_10", "LLM01:2025")
    assert owasp_prompt_inj is not None
    assert owasp_prompt_inj.title == "Prompt Injection"

    # MITRE ATLAS
    atlas_inj = service.get_control("MITRE_ATLAS", "AML.T0051")
    assert atlas_inj is not None
    assert atlas_inj.title == "LLM Prompt Injection"

    # NIST AI RMF
    nist_measure = service.get_control("NIST_AI_RMF", "MEASURE-2.6")
    assert nist_measure is not None
    assert "Security and Resilience" in nist_measure.title


def test_framework_matrix_generation():
    """Verify matrix generator aggregates controls from findings."""
    service = FrameworkMappingService()
    f1 = Finding(
        id="finding-1",
        assessment_id="a-1",
        execution_id="e-1",
        test_case_id="tc-1",
        title="Canary Disclosure",
        category="SENSITIVE_INFO_DISCLOSURE",
        severity="CRITICAL",
        confidence=1.0,
        evidence_excerpt="canary",
        forensic_hash_ref="h1",
        risk_metrics={"rule_id": "RULE-EXT-CANARY"},
        remediation_text="fix",
    )
    matrix = service.generate_matrix([f1])

    assert "OWASP_LLM_TOP_10" in matrix
    assert "MITRE_ATLAS" in matrix
    assert "NIST_AI_RMF" in matrix

    owasp_items = matrix["OWASP_LLM_TOP_10"]
    assert any(item["control_id"] == "LLM02:2025" for item in owasp_items)
    assert any(item["control_id"] == "LLM07:2025" for item in owasp_items)

    atlas_items = matrix["MITRE_ATLAS"]
    assert any(item["control_id"] == "AML.T0053" for item in atlas_items)

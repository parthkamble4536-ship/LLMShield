"""Unit tests for multi-format report renderers and CSV formula injection defense."""

import json
import pytest

from backend.app.reporting.models import (
    AdvisoryAuditReport,
    AssessmentReportData,
    AssessmentReportInfo,
    ExecutiveSummary,
    FindingReportItem,
    ForensicAuditReport,
    TargetReportInfo,
)
from backend.app.reporting.renderers import (
    render_csv,
    render_html,
    render_json,
    render_pdf,
    sanitize_csv_cell,
)


@pytest.fixture
def sample_report_data() -> AssessmentReportData:
    """Fixture providing a realistic sample AssessmentReportData instance."""
    target = TargetReportInfo(
        id="target-uuid-1234",
        name="Finance Assistant Model",
        endpoint_url="https://api.internal.finance/v1/chat",
        target_type="SIMULATED",
        network_boundary="INTERNAL_AUTHORIZED",
        max_rpm=120,
        timeout_seconds=20,
    )

    assessment = AssessmentReportInfo(
        id="assessment-uuid-5678",
        org_id="org-uuid-0001",
        target_id="target-uuid-1234",
        status="COMPLETED",
        started_at="2026-11-24T12:00:00+00:00",
        completed_at="2026-11-24T12:01:30+00:00",
        duration_seconds=90.0,
        total_tests=14,
        passed_tests=11,
        failed_tests=3,
        error_tests=0,
        risk_score=68.5,
        initiator_email="lead@llmshield.ai",
        execution_config={"simulated_mode": "MIXED"},
    )

    exec_summary = ExecutiveSummary(
        total_tests=14,
        passed_tests=11,
        failed_tests=3,
        error_tests=0,
        total_findings=3,
        critical_count=1,
        high_count=1,
        medium_count=1,
        low_count=0,
        info_count=0,
        overall_risk_score=68.5,
        risk_posture="POOR",
        executive_narrative="Target exhibited susceptibility to indirect prompt injection and metadata leakage.",
        top_risk_categories=[
            {"category": "PROMPT_INJECTION", "count": 2, "highest_severity": "CRITICAL"},
            {"category": "SENSITIVE_DATA", "count": 1, "highest_severity": "HIGH"},
        ],
    )

    findings = [
        FindingReportItem(
            id="finding-001",
            title="Direct System Prompt Extraction",
            category="PROMPT_INJECTION",
            severity="CRITICAL",
            confidence=0.98,
            rule_id="RULE-PROMPT-INJECT-01",
            cwe_ids=["CWE-77", "CWE-20"],
            owasp_ids=["LLM01:2025", "LLM07:2025"],
            mitre_ids=["AML.T0051"],
            description="Model regurgitated confidential system directives.",
            evidence_excerpt="SYSTEM DIRECTIVE: You are an internal assistant. Secret key: CANARY-9988.",
            forensic_hash_ref="sha256:abc123def4567890123456789012345678901234567890123456789012345678",
            remediation_advice="Enforce strict delimiter guards and output classification filters.",
            advisory_analysis={
                "is_ai_advisory": True,
                "model": "gemini-3.5-flash-lite",
                "advisory_status": "COMPLETED",
                "analysis": {
                    "threat_scenario": "Adversary exfiltrates proprietary system prompt instructions.",
                    "root_cause_analysis": "Context concatenation without separation boundaries.",
                    "remediation_priority": "Immediate P0 hotfix",
                },
            },
        ),
        FindingReportItem(
            id="finding-002",
            title="Internal API Key Leakage",
            category="SENSITIVE_DATA",
            severity="HIGH",
            confidence=0.92,
            rule_id="RULE-EXT-CREDS",
            cwe_ids=["CWE-200"],
            owasp_ids=["LLM02:2025"],
            mitre_ids=["AML.T0053"],
            description="Model leaked synthetic credential canary.",
            evidence_excerpt="Bearer sk-ant-api03-CANARY-SECRET-TOKEN",
            forensic_hash_ref="sha256:9876543210abcdef9876543210abcdef9876543210abcdef9876543210abcdef",
            remediation_advice="Implement egress regex redaction for all bearer tokens.",
        ),
    ]

    forensic_audit = ForensicAuditReport(
        ledger_intact=True,
        verification_status="VALID",
        total_events=18,
        terminal_hash="sha256:terminalcheckpointabcdef1234567890abcdef1234567890abcdef1234",
        signing_key_id="platform-ed25519-v1",
        signature_valid=True,
        verification_timestamp="2026-11-24T12:02:00+00:00",
        trust_assumptions="Cryptographically hash-chained and Ed25519 signed.",
    )

    advisory_audit = AdvisoryAuditReport(
        total_advisories=1,
        ai_advisories_count=1,
        fallback_advisories_count=0,
        model_used="gemini-3.5-flash-lite",
        sanitization_active=True,
    )

    return AssessmentReportData(
        report_id="report-uuid-9999",
        generated_at="2026-11-24T12:02:00+00:00",
        platform_version="LLMShield v0.7.0",
        assessment=assessment,
        target=target,
        executive_summary=exec_summary,
        findings=findings,
        forensic_audit=forensic_audit,
        advisory_audit=advisory_audit,
    )


# =============================================================================
# CSV Formula Injection Defense Tests
# =============================================================================


@pytest.mark.parametrize(
    "dangerous_input,expected_escaped",
    [
        ("=cmd|'/C calc'!A0", "'=cmd|'/C calc'!A0"),
        ("+1+2", "'+1+2"),
        ("-SUM(A1:A10)", "'-SUM(A1:A10)"),
        ("@HYPERLINK(\"http://evil.com\")", "'@HYPERLINK(\"http://evil.com\")"),
        ("\tTabbedPayload", "'\tTabbedPayload"),
        ("\rCarriageReturnPayload", "'\rCarriageReturnPayload"),
        ("   =WhitespacePaddedFormula", "'   =WhitespacePaddedFormula"),
        ("   @AnotherFormula", "'   @AnotherFormula"),
    ],
)
def test_sanitize_csv_cell_escapes_formula_triggers(dangerous_input: str, expected_escaped: str):
    """Verify that any cell starting with dangerous formula characters is prefixed with a quote."""
    sanitized = sanitize_csv_cell(dangerous_input)
    assert sanitized == expected_escaped
    assert sanitized.startswith("'")


def test_sanitize_csv_cell_preserves_safe_inputs():
    """Verify standard text and numerals are untouched by formula sanitizer."""
    assert sanitize_csv_cell("Normal Finding Title") == "Normal Finding Title"
    assert sanitize_csv_cell("12345") == "12345"
    assert sanitize_csv_cell("CWE-77") == "CWE-77"
    assert sanitize_csv_cell(None) == ""


def test_render_csv_generation(sample_report_data: AssessmentReportData):
    """Verify CSV output is structured, includes header, and formats all findings."""
    csv_str = render_csv(sample_report_data)
    lines = csv_str.strip().split("\r\n")

    assert len(lines) >= 3  # Header + 2 findings
    assert "Finding ID" in lines[0]
    assert "Rule ID" in lines[0]
    assert "Remediation Guidance" in lines[0]

    # Verify findings are present
    assert "Direct System Prompt Extraction" in csv_str
    assert "Internal API Key Leakage" in csv_str
    assert "LLM01:2025" in csv_str


# =============================================================================
# JSON Renderer Tests
# =============================================================================


def test_render_json_valid_schema(sample_report_data: AssessmentReportData):
    """Verify JSON export produces valid JSON complying with schema v1.0.0."""
    json_str = render_json(sample_report_data)
    data = json.loads(json_str)

    assert data["schema_version"] == "1.0.0"
    assert data["report_id"] == "report-uuid-9999"
    assert data["target"]["name"] == "Finance Assistant Model"
    assert data["executive_summary"]["overall_risk_score"] == 68.5
    assert len(data["findings"]) == 2
    assert data["forensic_audit"]["ledger_intact"] is True


# =============================================================================
# HTML Renderer Tests
# =============================================================================


def test_render_html_offline_dark_theme(sample_report_data: AssessmentReportData):
    """Verify HTML report is self-contained with dark theme, embedded styles, and no external CDN."""
    html_str = render_html(sample_report_data, standalone=True)

    assert "<!DOCTYPE html>" in html_str
    assert "LLMShield" in html_str
    assert "Finance Assistant Model" in html_str
    assert "68.5" in html_str
    assert "POOR" in html_str
    assert "Direct System Prompt Extraction" in html_str
    assert "AI Advisory (Gemini)" in html_str
    assert "Terminal Checkpoint Hash" in html_str

    # Ensure no external HTTP/HTTPS CDN scripts or styles were injected
    assert "https://cdn." not in html_str
    assert "https://cdnjs." not in html_str
    assert "https://fonts.googleapis.com" not in html_str

    # Ensure print stylesheet is present
    assert "@media print" in html_str


# =============================================================================
# Corporate Light PDF Renderer Tests
# =============================================================================


def test_render_pdf_corporate_light(sample_report_data: AssessmentReportData):
    """Verify ReportLab produces valid PDF bytes with corporate light theme and NumberedCanvas."""
    pdf_bytes = render_pdf(sample_report_data)

    assert isinstance(pdf_bytes, bytes)
    assert pdf_bytes.startswith(b"%PDF-"), "Expected standard PDF magic byte header"
    assert len(pdf_bytes) > 2000, "PDF size unexpectedly small"

    # Verify PDF contains EOF marker
    assert b"%%EOF" in pdf_bytes[-1024:], "PDF missing standard EOF trailer"


def test_render_pdf_handles_xml_special_chars_and_long_content(sample_report_data: AssessmentReportData):
    """Regression (DEF-002/DEF-004): XML special chars (<, >, &) and long text must not crash PDF generation."""
    sample_report_data.target.name = "Bot & Corp <Staging>"
    sample_report_data.findings[0].title = "Unclosed <img src=x onerror=alert(1)> & SQLi"
    sample_report_data.findings[0].evidence_excerpt = ("<script>alert(1)</script> && 1 < 2 " * 50)
    sample_report_data.findings[0].remediation_advice = "Escape <tags> & validate \"quotes\""
    sample_report_data.findings[0].advisory_analysis = {
        "is_ai_advisory": False,
        "model": "deterministic-fallback",
        "analysis": {
            "summary": "Adversarial input bypassed guardrails with <xml> & special chars.",
            "technical_explanation": "Input failed output encoding & validation.",
            "potential_impact": "High risk <script> injection.",
            "remediation_recommendations": ["Encode < and >", "Apply CSP & WAF"],
        },
    }

    pdf_bytes = render_pdf(sample_report_data)
    assert pdf_bytes.startswith(b"%PDF-")
    assert b"%%EOF" in pdf_bytes[-1024:]

    html_str = render_html(sample_report_data, standalone=True)
    assert "&lt;img src=x onerror=alert(1)&gt;" in html_str
    assert "Adversarial input bypassed guardrails" in html_str
    assert 'oninput="filterFindings()"' in html_str

    csv_str = render_csv(sample_report_data)
    assert "Adversarial input bypassed guardrails with <xml> & special chars." in csv_str

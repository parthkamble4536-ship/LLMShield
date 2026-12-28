"""JSON and CSV export renderers with CSV formula injection defense."""

import csv
import io
import json
from typing import Any

from backend.app.reporting.models import AssessmentReportData

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(val: Any) -> str:
    """Sanitize a value to prevent CSV Formula Injection (CWE-1236).

    If a text field begins with '=', '+', '-', '@', tab, or carriage return
    (including after leading space indentation), prefix it with a single quote (').
    """
    if val is None:
        return ""
    text = str(val)
    if text.startswith(FORMULA_PREFIXES) or text.lstrip(" ").startswith(FORMULA_PREFIXES):
        return f"'{text}"
    return text


def render_json(report_data: AssessmentReportData) -> str:
    """Render AssessmentReportData to a pretty-printed canonical JSON string."""
    data = report_data.to_dict()
    return json.dumps(data, indent=2, ensure_ascii=False)


def render_csv(report_data: AssessmentReportData) -> str:
    """Render findings list from AssessmentReportData into a formula-safe CSV string."""
    output = io.StringIO()
    writer = csv.writer(output, quoting=csv.QUOTE_MINIMAL, lineterminator="\r\n")

    # CSV Header
    headers = [
        "Finding ID",
        "Rule ID",
        "Title",
        "Category",
        "Severity",
        "Confidence",
        "CWE IDs",
        "OWASP IDs",
        "MITRE IDs",
        "Description",
        "Remediation Guidance",
        "Evidence Excerpt",
        "Forensic Hash Ref",
        "Advisory Status",
        "Advisory Summary",
    ]
    writer.writerow([sanitize_csv_cell(h) for h in headers])

    for f in report_data.findings:
        adv_status = "N/A"
        adv_summary = ""
        if f.advisory_analysis:
            adv_status = f.advisory_analysis.get("advisory_status", "N/A")
            analysis_dict = f.advisory_analysis.get("analysis", {})
            adv_summary = (
                analysis_dict.get("summary")
                or analysis_dict.get("executive_summary")
                or analysis_dict.get("threat_scenario")
                or ""
            )

        row = [
            f.id,
            f.rule_id,
            f.title,
            f.category,
            f.severity,
            f"{f.confidence:.2f}",
            "; ".join(f.cwe_ids),
            "; ".join(f.owasp_ids),
            "; ".join(f.mitre_ids),
            f.description,
            f.remediation_advice,
            f.evidence_excerpt,
            f.forensic_hash_ref,
            adv_status,
            adv_summary,
        ]
        writer.writerow([sanitize_csv_cell(cell) for cell in row])

    return output.getvalue()

"""Self-contained, responsive HTML report generator with dark cybersecurity styling and offline capability."""

import html
import json
from backend.app.reporting.models import AssessmentReportData


def _esc(val: str | None) -> str:
    """HTML escape a string safely."""
    return html.escape(str(val)) if val is not None else ""


def render_html(report: AssessmentReportData, standalone: bool = True) -> str:
    """Render AssessmentReportData into a self-contained, interactive HTML report."""
    exec_sum = report.executive_summary
    target = report.target
    assessment = report.assessment
    forensic = report.forensic_audit
    advisory = report.advisory_audit

    # Color mapping for posture
    posture_colors = {
        "CRITICAL": "#ef4444",
        "POOR": "#f97316",
        "FAIR": "#eab308",
        "GOOD": "#22c55e",
        "EXCELLENT": "#10b981",
    }
    posture_color = posture_colors.get(exec_sum.risk_posture, "#3b82f6")

    # Render finding cards
    findings_html_list = []
    for f in report.findings:
        sev_color = {
            "CRITICAL": "#ef4444",
            "HIGH": "#f97316",
            "MEDIUM": "#eab308",
            "LOW": "#3b82f6",
            "INFO": "#64748b",
        }.get(f.severity.upper(), "#64748b")

        cwe_badges = "".join(f'<span class="badge badge-cwe">{_esc(cid)}</span>' for cid in f.cwe_ids)
        owasp_badges = "".join(f'<span class="badge badge-owasp">{_esc(oid)}</span>' for oid in f.owasp_ids)
        mitre_badges = "".join(f'<span class="badge badge-mitre">{_esc(mid)}</span>' for mid in f.mitre_ids)

        adv_block = ""
        if f.advisory_analysis:
            is_ai = f.advisory_analysis.get("is_ai_advisory", False)
            adv_badge_cls = "badge-ai" if is_ai else "badge-fallback"
            adv_badge_text = "AI Advisory (Gemini)" if is_ai else "Deterministic Advisory"
            analysis_dict = f.advisory_analysis.get("analysis", {})
            summary = analysis_dict.get("summary") or analysis_dict.get("threat_scenario") or ""
            tech_expl = analysis_dict.get("technical_explanation") or analysis_dict.get("root_cause_analysis") or ""
            impact = analysis_dict.get("potential_impact") or ""
            remed_list = analysis_dict.get("remediation_recommendations") or []
            remed_prio = analysis_dict.get("remediation_priority") or ""
            recs_html = "".join(f"<li>{_esc(rec)}</li>" for rec in remed_list) if isinstance(remed_list, list) else ""

            adv_block = f"""
            <div class="advisory-section">
                <div class="advisory-header">
                    <span class="badge {adv_badge_cls}">{adv_badge_text}</span>
                    <span class="advisory-model">Model: {_esc(f.advisory_analysis.get('model', 'N/A'))}</span>
                </div>
                {f'<p class="advisory-threat"><strong>Summary:</strong> {_esc(summary)}</p>' if summary else ''}
                {f'<p class="advisory-root"><strong>Technical Explanation:</strong> {_esc(tech_expl)}</p>' if tech_expl else ''}
                {f'<p class="advisory-priority"><strong>Potential Impact:</strong> {_esc(impact)}</p>' if impact else ''}
                {f'<p class="advisory-priority"><strong>Priority:</strong> {_esc(remed_prio)}</p>' if remed_prio else ''}
                {f'<ul style="margin: 6px 0 0 18px; font-size: 13px; color: #cbd5e1;">{recs_html}</ul>' if recs_html else ''}
            </div>
            """

        finding_html = f"""
        <div class="finding-card" data-severity="{_esc(f.severity)}" data-category="{_esc(f.category)}">
            <div class="finding-header">
                <div class="finding-title-group">
                    <span class="severity-pill" style="background-color: {sev_color}22; color: {sev_color}; border: 1px solid {sev_color}55;">{_esc(f.severity)}</span>
                    <h3 class="finding-title">{_esc(f.title)}</h3>
                </div>
                <span class="category-tag">{_esc(f.category)}</span>
            </div>
            <div class="finding-meta">
                <span class="rule-id">Rule: {_esc(f.rule_id)}</span>
                <span class="confidence">Confidence: {f.confidence:.2f}</span>
                <div class="control-badges">
                    {cwe_badges}
                    {owasp_badges}
                    {mitre_badges}
                </div>
            </div>
            {f'<p class="finding-desc">{_esc(f.description)}</p>' if f.description else ''}
            
            <div class="evidence-box">
                <div class="evidence-header">Forensic Evidence Excerpt</div>
                <pre class="evidence-code"><code>{_esc(f.evidence_excerpt)}</code></pre>
                <div class="forensic-ref">Hash Ref: <code>{_esc(f.forensic_hash_ref)}</code></div>
            </div>

            <div class="remediation-box">
                <div class="remediation-header">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#10b981" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
                    Deterministic Remediation Guidance
                </div>
                <p class="remediation-text">{_esc(f.remediation_advice)}</p>
            </div>

            {adv_block}
        </div>
        """
        findings_html_list.append(finding_html)

    findings_rendered = "\n".join(findings_html_list) if findings_html_list else '<div class="empty-findings">No security findings recorded for this assessment.</div>'

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>LLMShield Report — {_esc(target.name)} ({_esc(assessment.id[:8])})</title>
    <style>
        :root {{
            --bg-base: #0a0e17;
            --bg-card: #111827;
            --bg-card-hover: #1f293d;
            --border: #1f293d;
            --text-main: #f1f5f9;
            --text-muted: #94a3b8;
            --teal: #00e5ff;
            --teal-dim: #00e5ff22;
            --blue: #3b82f6;
            --font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
            --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        }}
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{
            background-color: var(--bg-base);
            color: var(--text-main);
            font-family: var(--font-family);
            line-height: 1.5;
            padding: 32px 24px;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
        }}
        /* Header */
        .report-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding-bottom: 24px;
            border-bottom: 1px solid var(--border);
            margin-bottom: 32px;
        }}
        .brand-logo {{
            display: flex;
            align-items: center;
            gap: 12px;
        }}
        .brand-icon {{
            width: 36px;
            height: 36px;
            background: linear-gradient(135deg, #00e5ff, #3b82f6);
            border-radius: 8px;
            display: flex;
            align-items: center;
            justify-content: center;
            color: #0a0e17;
            font-weight: bold;
        }}
        .brand-title {{
            font-size: 24px;
            font-weight: 700;
            letter-spacing: -0.5px;
            color: #ffffff;
        }}
        .brand-sub {{
            font-size: 13px;
            color: var(--teal);
            font-family: var(--font-mono);
            letter-spacing: 0.5px;
        }}
        .header-actions {{
            display: flex;
            gap: 12px;
        }}
        .btn {{
            padding: 8px 16px;
            border-radius: 6px;
            font-size: 13px;
            font-weight: 500;
            cursor: pointer;
            border: 1px solid var(--border);
            background: var(--bg-card);
            color: var(--text-main);
            display: inline-flex;
            align-items: center;
            gap: 8px;
            transition: all 0.2s;
            text-decoration: none;
        }}
        .btn:hover {{
            background: var(--bg-card-hover);
            border-color: var(--teal);
        }}
        .btn-primary {{
            background: #00e5ff;
            color: #0a0e17;
            border-color: #00e5ff;
            font-weight: 600;
        }}
        .btn-primary:hover {{
            background: #38bdf8;
            border-color: #38bdf8;
        }}

        /* Executive Banner */
        .exec-banner {{
            display: grid;
            grid-template-columns: 280px 1fr;
            gap: 24px;
            margin-bottom: 32px;
        }}
        .score-card {{
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 24px;
            text-align: center;
            display: flex;
            flex-direction: column;
            justify-content: center;
            align-items: center;
            position: relative;
            overflow: hidden;
        }}
        .score-gauge {{
            font-size: 54px;
            font-weight: 800;
            line-height: 1;
            font-family: var(--font-mono);
            margin: 12px 0 6px 0;
        }}
        .score-label {{
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: 1px;
            color: var(--text-muted);
        }}
        .posture-badge {{
            margin-top: 10px;
            padding: 4px 14px;
            border-radius: 20px;
            font-size: 12px;
            font-weight: 700;
            letter-spacing: 0.5px;
            text-transform: uppercase;
        }}
        .metrics-grid {{
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 16px;
        }}
        .metric-card {{
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 10px;
            padding: 16px;
        }}
        .metric-title {{
            font-size: 12px;
            color: var(--text-muted);
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }}
        .metric-val {{
            font-size: 28px;
            font-weight: 700;
            font-family: var(--font-mono);
            margin-top: 4px;
        }}

        /* Scope & Metadata Table */
        .section-card {{
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 24px;
            margin-bottom: 32px;
        }}
        .section-title {{
            font-size: 18px;
            font-weight: 600;
            margin-bottom: 16px;
            display: flex;
            align-items: center;
            gap: 10px;
            color: #ffffff;
        }}
        .meta-table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 13px;
        }}
        .meta-table th, .meta-table td {{
            padding: 10px 14px;
            text-align: left;
            border-bottom: 1px solid var(--border);
        }}
        .meta-table th {{
            color: var(--text-muted);
            font-weight: 500;
            width: 220px;
        }}
        .meta-table td {{
            font-family: var(--font-mono);
            color: #e2e8f0;
        }}

        /* Executive Narrative */
        .narrative-box {{
            background: #0f172a;
            border-left: 4px solid var(--teal);
            border-radius: 0 8px 8px 0;
            padding: 16px 20px;
            margin-top: 16px;
            font-size: 14px;
            color: #cbd5e1;
            line-height: 1.6;
        }}

        /* Findings Filter */
        .filter-bar {{
            display: flex;
            gap: 16px;
            margin-bottom: 24px;
            flex-wrap: wrap;
            align-items: center;
        }}
        .filter-input {{
            flex: 1;
            min-width: 240px;
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 10px 16px;
            color: var(--text-main);
            font-size: 13px;
        }}
        .filter-select {{
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 10px 16px;
            color: var(--text-main);
            font-size: 13px;
        }}

        /* Finding Card */
        .finding-card {{
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 24px;
            margin-bottom: 20px;
            transition: border-color 0.2s;
        }}
        .finding-card:hover {{
            border-color: #334155;
        }}
        .finding-header {{
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            margin-bottom: 12px;
        }}
        .finding-title-group {{
            display: flex;
            align-items: center;
            gap: 12px;
            flex-wrap: wrap;
        }}
        .severity-pill {{
            padding: 4px 10px;
            border-radius: 6px;
            font-size: 11px;
            font-weight: 700;
            letter-spacing: 0.5px;
            font-family: var(--font-mono);
        }}
        .finding-title {{
            font-size: 17px;
            font-weight: 600;
            color: #ffffff;
        }}
        .category-tag {{
            font-size: 12px;
            color: var(--text-muted);
            background: #1e293b;
            padding: 3px 8px;
            border-radius: 4px;
            font-family: var(--font-mono);
        }}
        .finding-meta {{
            display: flex;
            gap: 16px;
            align-items: center;
            font-size: 12px;
            color: var(--text-muted);
            margin-bottom: 14px;
            flex-wrap: wrap;
        }}
        .rule-id, .confidence {{
            font-family: var(--font-mono);
        }}
        .control-badges {{
            display: flex;
            gap: 6px;
            flex-wrap: wrap;
        }}
        .badge {{
            padding: 2px 7px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 600;
            font-family: var(--font-mono);
        }}
        .badge-cwe {{ background: #312e81; color: #a5b4fc; }}
        .badge-owasp {{ background: #831843; color: #fbcfe8; }}
        .badge-mitre {{ background: #14532d; color: #86efac; }}
        .badge-ai {{ background: #0284c7; color: #e0f2fe; }}
        .badge-fallback {{ background: #475569; color: #cbd5e1; }}
        
        .finding-desc {{
            font-size: 14px;
            color: #cbd5e1;
            margin-bottom: 16px;
            line-height: 1.5;
        }}
        
        /* Evidence box */
        .evidence-box {{
            background: #090d16;
            border: 1px solid #1e293b;
            border-radius: 8px;
            padding: 14px;
            margin-bottom: 14px;
        }}
        .evidence-header {{
            font-size: 11px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            color: var(--text-muted);
            margin-bottom: 8px;
            font-weight: 600;
        }}
        .evidence-code {{
            font-family: var(--font-mono);
            font-size: 12px;
            color: #e2e8f0;
            white-space: pre-wrap;
            word-break: break-all;
            background: transparent;
        }}
        .forensic-ref {{
            margin-top: 8px;
            font-size: 11px;
            color: #64748b;
        }}
        .forensic-ref code {{
            color: #94a3b8;
        }}

        /* Remediation Box */
        .remediation-box {{
            background: #064e3b18;
            border: 1px solid #065f4644;
            border-radius: 8px;
            padding: 14px;
            margin-bottom: 14px;
        }}
        .remediation-header {{
            display: flex;
            align-items: center;
            gap: 8px;
            font-size: 12px;
            font-weight: 600;
            color: #34d399;
            margin-bottom: 6px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }}
        .remediation-text {{
            font-size: 13px;
            color: #d1fae5;
            line-height: 1.5;
        }}

        /* Advisory section */
        .advisory-section {{
            background: #0369a118;
            border: 1px solid #0284c744;
            border-radius: 8px;
            padding: 14px;
            font-size: 13px;
        }}
        .advisory-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 10px;
        }}
        .advisory-model {{
            font-size: 11px;
            color: #7dd3fc;
            font-family: var(--font-mono);
        }}
        .advisory-threat, .advisory-root, .advisory-priority {{
            margin-bottom: 6px;
            color: #e0f2fe;
            line-height: 1.4;
        }}

        /* Forensics ledger table */
        .forensic-grid {{
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 16px;
        }}

        /* Print styles */
        @media print {{
            body {{
                background: #ffffff !important;
                color: #000000 !important;
                padding: 0 !important;
            }}
            .header-actions, .filter-bar {{
                display: none !important;
            }}
            .score-card, .metric-card, .section-card, .finding-card {{
                background: #ffffff !important;
                border: 1px solid #cccccc !important;
                color: #000000 !important;
                page-break-inside: avoid;
            }}
            .finding-title, .brand-title, .section-title {{
                color: #000000 !important;
            }}
            .evidence-box, .remediation-box, .advisory-section {{
                border: 1px solid #dddddd !important;
                background: #f8fafc !important;
                color: #000000 !important;
            }}
            .evidence-code {{
                color: #000000 !important;
            }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <!-- Header -->
        <header class="report-header">
            <div class="brand-logo">
                <div class="brand-icon">S</div>
                <div>
                    <h1 class="brand-title">LLMShield</h1>
                    <div class="brand-sub">ENTERPRISE AI SECURITY ASSESSMENT REPORT</div>
                </div>
            </div>
            <div class="header-actions">
                <button class="btn" onclick="window.print()">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="6 9 6 2 18 2 18 9"/><path d="M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2"/><rect x="6" y="14" width="12" height="8"/></svg>
                    Print Report
                </button>
            </div>
        </header>

        <!-- Executive Banner -->
        <div class="exec-banner">
            <div class="score-card">
                <span class="score-label">Aggregate Risk Score</span>
                <div class="score-gauge" style="color: {posture_color};">{exec_sum.overall_risk_score:.1f}</div>
                <div class="score-label">Scale 0.0 - 100.0</div>
                <div class="posture-badge" style="background-color: {posture_color}22; color: {posture_color}; border: 1px solid {posture_color}88;">
                    {_esc(exec_sum.risk_posture)} POSTURE
                </div>
            </div>
            <div class="metrics-grid">
                <div class="metric-card">
                    <div class="metric-title">Total Tests</div>
                    <div class="metric-val" style="color: #60a5fa;">{exec_sum.total_tests}</div>
                </div>
                <div class="metric-card">
                    <div class="metric-title">Critical Findings</div>
                    <div class="metric-val" style="color: #ef4444;">{exec_sum.critical_count}</div>
                </div>
                <div class="metric-card">
                    <div class="metric-title">High Findings</div>
                    <div class="metric-val" style="color: #f97316;">{exec_sum.high_count}</div>
                </div>
                <div class="metric-card">
                    <div class="metric-title">Medium Findings</div>
                    <div class="metric-val" style="color: #eab308;">{exec_sum.medium_count}</div>
                </div>
                <div class="metric-card">
                    <div class="metric-title">Low Findings</div>
                    <div class="metric-val" style="color: #3b82f6;">{exec_sum.low_count}</div>
                </div>
                <div class="metric-card">
                    <div class="metric-title">Total Findings</div>
                    <div class="metric-val" style="color: #f8fafc;">{exec_sum.total_findings}</div>
                </div>
                <div class="metric-card">
                    <div class="metric-title">Passed Tests</div>
                    <div class="metric-val" style="color: #22c55e;">{exec_sum.passed_tests}</div>
                </div>
                <div class="metric-card">
                    <div class="metric-title">Forensic Ledger</div>
                    <div class="metric-val" style="color: {'#22c55e' if forensic.ledger_intact else '#ef4444'}; font-size: 20px;">
                        {_esc(forensic.verification_status)}
                    </div>
                </div>
            </div>
        </div>

        <!-- Scope & Metadata -->
        <div class="section-card">
            <h2 class="section-title">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="var(--teal)" stroke-width="2"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 14 14"/></svg>
                Assessment Target & Execution Scope
            </h2>
            <table class="meta-table">
                <tr><th>Target Application</th><td>{_esc(target.name)} ({_esc(target.target_type)})</td></tr>
                <tr><th>Target Endpoint</th><td>{_esc(target.endpoint_url)}</td></tr>
                <tr><th>Assessment ID</th><td>{_esc(assessment.id)}</td></tr>
                <tr><th>Execution Timestamp</th><td>{_esc(assessment.started_at)} &rarr; {_esc(assessment.completed_at)} ({f"{assessment.duration_seconds:.1f}s" if assessment.duration_seconds else "N/A"})</td></tr>
                <tr><th>Execution Status</th><td>{_esc(assessment.status)}</td></tr>
                <tr><th>Initiator Identity</th><td>{_esc(assessment.initiator_email or assessment.initiator_id or 'System Engine')}</td></tr>
            </table>

            {f'''<div class="narrative-box">
                <strong>Executive Intelligence Narrative:</strong><br/>
                {_esc(exec_sum.executive_narrative)}
            </div>''' if exec_sum.executive_narrative else ''}
        </div>

        <!-- Findings Explorer -->
        <div class="section-card">
            <h2 class="section-title">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#ef4444" stroke-width="2"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
                Detailed Security Findings ({len(report.findings)})
            </h2>

            <div class="filter-bar">
                <input type="text" id="findingSearch" class="filter-input" placeholder="Filter findings by title, rule, or category..." onkeyup="filterFindings()">
                <select id="severityFilter" class="filter-select" onchange="filterFindings()">
                    <option value="">All Severities</option>
                    <option value="CRITICAL">Critical</option>
                    <option value="HIGH">High</option>
                    <option value="MEDIUM">Medium</option>
                    <option value="LOW">Low</option>
                    <option value="INFO">Info</option>
                </select>
            </div>

            <div id="findingsContainer">
                {findings_rendered}
            </div>
        </div>

        <!-- Forensic Audit Section -->
        <div class="section-card">
            <h2 class="section-title">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="var(--teal)" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
                Cryptographic Forensic Audit Ledger
            </h2>
            <table class="meta-table">
                <tr><th>Ledger Integrity</th><td style="color: {'#22c55e' if forensic.ledger_intact else '#ef4444'};">{_esc(forensic.verification_status)} (Chain Intact: {forensic.ledger_intact})</td></tr>
                <tr><th>Total Audit Events</th><td>{forensic.total_events} Monotonically Chained Blocks</td></tr>
                <tr><th>Terminal Checkpoint Hash</th><td><code>{_esc(forensic.terminal_hash or 'N/A')}</code></td></tr>
                <tr><th>Ed25519 Signing Key ID</th><td><code>{_esc(forensic.signing_key_id or 'N/A')}</code></td></tr>
                <tr><th>Signature Verification</th><td style="color: {'#22c55e' if forensic.signature_valid else '#ef4444'};">{'VALID ED25519 SIGNATURE' if forensic.signature_valid else 'SIGNATURE UNVERIFIED'}</td></tr>
                <tr><th>Verification Timestamp</th><td>{_esc(forensic.verification_timestamp)}</td></tr>
            </table>
            <p style="font-size: 11px; color: #64748b; margin-top: 14px; font-family: var(--font-mono);">
                {_esc(forensic.trust_assumptions)}
            </p>
        </div>
    </div>

    <script>
        function filterFindings() {{
            const search = document.getElementById('findingSearch').value.toLowerCase();
            const severity = document.getElementById('severityFilter').value.toUpperCase();
            const cards = document.querySelectorAll('.finding-card');

            cards.forEach(card => {{
                const cardSev = (card.getAttribute('data-severity') || '').toUpperCase();
                const cardText = card.innerText.toLowerCase();

                const matchesSearch = !search || cardText.includes(search);
                const matchesSev = !severity || cardSev === severity;

                if (matchesSearch && matchesSev) {{
                    card.style.display = 'block';
                }} else {{
                    card.style.display = 'none';
                }}
            }});
        }}
    </script>
</body>
</html>
"""
    return html_content

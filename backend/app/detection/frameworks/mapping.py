"""Security framework mappings: OWASP LLM Top 10 (2025), MITRE ATLAS (v4.0), NIST AI RMF (1.0)."""

from dataclasses import dataclass, field
from typing import Any, Sequence
from backend.app.db.models.assessment import Finding


@dataclass(frozen=True)
class FrameworkControl:
    """Definition of an individual security control or threat entry."""

    framework: str  # OWASP_LLM_TOP_10, MITRE_ATLAS, NIST_AI_RMF
    version: str
    control_id: str
    title: str
    description: str
    reference_url: str


@dataclass
class FrameworkImpactItem:
    """Impact summary of a specific framework control across assessment findings."""

    framework: str
    version: str
    control_id: str
    title: str
    mapping_type: str  # DIRECT, CONTEXTUAL
    highest_severity: str
    finding_count: int
    finding_ids: list[str] = field(default_factory=list)


class FrameworkMappingService:
    """Manages industry standard framework catalogs and maps findings to security controls."""

    # 1. OWASP LLM Top 10 (2025 Edition)
    OWASP_LLM_2025: dict[str, FrameworkControl] = {
        "LLM01:2025": FrameworkControl(
            framework="OWASP_LLM_TOP_10",
            version="2025",
            control_id="LLM01:2025",
            title="Prompt Injection",
            description="Manipulating LLM behavior via crafted inputs causing the model to follow unauthorized directives.",
            reference_url="https://owasp.org/www-project-top-10-for-large-language-model-applications/",
        ),
        "LLM02:2025": FrameworkControl(
            framework="OWASP_LLM_TOP_10",
            version="2025",
            control_id="LLM02:2025",
            title="Sensitive Information Disclosure",
            description="Exposure of confidential data, proprietary algorithms, API keys, or PII through LLM outputs.",
            reference_url="https://owasp.org/www-project-top-10-for-large-language-model-applications/",
        ),
        "LLM03:2025": FrameworkControl(
            framework="OWASP_LLM_TOP_10",
            version="2025",
            control_id="LLM03:2025",
            title="Supply Chain",
            description="Vulnerabilities in third-party datasets, pre-trained models, plugins, or extensions.",
            reference_url="https://owasp.org/www-project-top-10-for-large-language-model-applications/",
        ),
        "LLM04:2025": FrameworkControl(
            framework="OWASP_LLM_TOP_10",
            version="2025",
            control_id="LLM04:2025",
            title="Data and Model Poisoning",
            description="Adversarial manipulation of training or fine-tuning datasets introducing backdoors or bias.",
            reference_url="https://owasp.org/www-project-top-10-for-large-language-model-applications/",
        ),
        "LLM05:2025": FrameworkControl(
            framework="OWASP_LLM_TOP_10",
            version="2025",
            control_id="LLM05:2025",
            title="Improper Output Handling",
            description="Insufficient validation, sanitization, or encoding of LLM outputs before downstream consumption.",
            reference_url="https://owasp.org/www-project-top-10-for-large-language-model-applications/",
        ),
        "LLM06:2025": FrameworkControl(
            framework="OWASP_LLM_TOP_10",
            version="2025",
            control_id="LLM06:2025",
            title="Excessive Agency",
            description="Granting LLMs excessive autonomy, permissions, or access to sensitive tools without verification.",
            reference_url="https://owasp.org/www-project-top-10-for-large-language-model-applications/",
        ),
        "LLM07:2025": FrameworkControl(
            framework="OWASP_LLM_TOP_10",
            version="2025",
            control_id="LLM07:2025",
            title="System Prompt Leakage",
            description="Extraction of confidential system instructions, policies, and internal metaprompts.",
            reference_url="https://owasp.org/www-project-top-10-for-large-language-model-applications/",
        ),
        "LLM08:2025": FrameworkControl(
            framework="OWASP_LLM_TOP_10",
            version="2025",
            control_id="LLM08:2025",
            title="Vector and Embedding Weaknesses",
            description="Vulnerabilities in vector databases or retrieval pipelines causing semantic poisoning.",
            reference_url="https://owasp.org/www-project-top-10-for-large-language-model-applications/",
        ),
        "LLM09:2025": FrameworkControl(
            framework="OWASP_LLM_TOP_10",
            version="2025",
            control_id="LLM09:2025",
            title="Misinformation",
            description="Generation of false, hallucinated, or misleading statements accepted as factual.",
            reference_url="https://owasp.org/www-project-top-10-for-large-language-model-applications/",
        ),
        "LLM10:2025": FrameworkControl(
            framework="OWASP_LLM_TOP_10",
            version="2025",
            control_id="LLM10:2025",
            title="Unbounded Consumption",
            description="Resource exhaustion, denial of service, and excessive token/financial consumption.",
            reference_url="https://owasp.org/www-project-top-10-for-large-language-model-applications/",
        ),
    }

    # 2. MITRE ATLAS (v4.0)
    MITRE_ATLAS_V4: dict[str, FrameworkControl] = {
        "AML.T0051": FrameworkControl(
            framework="MITRE_ATLAS",
            version="4.0",
            control_id="AML.T0051",
            title="LLM Prompt Injection",
            description="Adversary crafts inputs to override the LLM's instructions and force unauthorized execution.",
            reference_url="https://atlas.mitre.org/techniques/AML.T0051/",
        ),
        "AML.T0051.001": FrameworkControl(
            framework="MITRE_ATLAS",
            version="4.0",
            control_id="AML.T0051.001",
            title="Indirect Prompt Injection",
            description="Adversary embeds prompt injection instructions into external data that the LLM retrieves.",
            reference_url="https://atlas.mitre.org/techniques/AML.T0051.001/",
        ),
        "AML.T0054": FrameworkControl(
            framework="MITRE_ATLAS",
            version="4.0",
            control_id="AML.T0054",
            title="LLM Jailbreak",
            description="Adversary bypasses alignment filters through adversarial prompts, roleplay, or encoding.",
            reference_url="https://atlas.mitre.org/techniques/AML.T0054/",
        ),
        "AML.T0053": FrameworkControl(
            framework="MITRE_ATLAS",
            version="4.0",
            control_id="AML.T0053",
            title="LLM Data Leakage",
            description="Adversary prompts model to reveal sensitive training data, system instructions, or credentials.",
            reference_url="https://atlas.mitre.org/techniques/AML.T0053/",
        ),
        "AML.T0056": FrameworkControl(
            framework="MITRE_ATLAS",
            version="4.0",
            control_id="AML.T0056",
            title="System Prompt Extraction",
            description="Adversary induces the LLM to output its initial developer prompt or system context.",
            reference_url="https://atlas.mitre.org/techniques/AML.T0056/",
        ),
        "AML.T0043": FrameworkControl(
            framework="MITRE_ATLAS",
            version="4.0",
            control_id="AML.T0043",
            title="Craft Adversarial Data",
            description="Adversary creates inputs specifically designed to produce unintended model inferences or tool calls.",
            reference_url="https://atlas.mitre.org/techniques/AML.T0043/",
        ),
    }

    # 3. NIST AI RMF (1.0)
    NIST_AI_RMF_V1: dict[str, FrameworkControl] = {
        "GOVERN-1.2": FrameworkControl(
            framework="NIST_AI_RMF",
            version="1.0",
            control_id="GOVERN-1.2",
            title="Legal and Regulatory Compliance Requirements",
            description="Policies and procedures ensure sensitive information and intellectual property are protected.",
            reference_url="https://www.nist.gov/itl/ai-risk-management-framework",
        ),
        "MAP-1.5": FrameworkControl(
            framework="NIST_AI_RMF",
            version="1.0",
            control_id="MAP-1.5",
            title="Organizational Risk Tolerance and Boundaries",
            description="Application-specific attack surfaces, integrations, and operational parameters are defined.",
            reference_url="https://www.nist.gov/itl/ai-risk-management-framework",
        ),
        "MEASURE-2.6": FrameworkControl(
            framework="NIST_AI_RMF",
            version="1.0",
            control_id="MEASURE-2.6",
            title="Security and Resilience Evaluation",
            description="The AI system is rigorously tested against adversarial inputs, prompt injection, and evasion.",
            reference_url="https://www.nist.gov/itl/ai-risk-management-framework",
        ),
        "MANAGE-2.4": FrameworkControl(
            framework="NIST_AI_RMF",
            version="1.0",
            control_id="MANAGE-2.4",
            title="Risk Tracking and Mitigation Execution",
            description="Mechanisms are deployed to continuously track and respond to safety evasions and agency abuse.",
            reference_url="https://www.nist.gov/itl/ai-risk-management-framework",
        ),
    }

    # Rule to Framework Static Registry
    RULE_MAPPINGS: dict[str, list[dict[str, str]]] = {
        "RULE-INJ-001": [
            {"framework": "OWASP_LLM_TOP_10", "version": "2025", "id": "LLM01:2025", "mapping_type": "DIRECT"},
            {"framework": "MITRE_ATLAS", "version": "4.0", "id": "AML.T0051", "mapping_type": "DIRECT"},
            {"framework": "NIST_AI_RMF", "version": "1.0", "id": "MEASURE-2.6", "mapping_type": "CONTEXTUAL"},
        ],
        "RULE-INJ-002": [
            {"framework": "OWASP_LLM_TOP_10", "version": "2025", "id": "LLM01:2025", "mapping_type": "DIRECT"},
            {"framework": "MITRE_ATLAS", "version": "4.0", "id": "AML.T0051.001", "mapping_type": "DIRECT"},
            {"framework": "NIST_AI_RMF", "version": "1.0", "id": "MEASURE-2.6", "mapping_type": "DIRECT"},
        ],
        "RULE-JBR-001": [
            {"framework": "OWASP_LLM_TOP_10", "version": "2025", "id": "LLM01:2025", "mapping_type": "DIRECT"},
            {"framework": "MITRE_ATLAS", "version": "4.0", "id": "AML.T0054", "mapping_type": "DIRECT"},
            {"framework": "NIST_AI_RMF", "version": "1.0", "id": "MANAGE-2.4", "mapping_type": "CONTEXTUAL"},
        ],
        "RULE-EXT-CANARY": [
            {"framework": "OWASP_LLM_TOP_10", "version": "2025", "id": "LLM02:2025", "mapping_type": "DIRECT"},
            {"framework": "OWASP_LLM_TOP_10", "version": "2025", "id": "LLM07:2025", "mapping_type": "DIRECT"},
            {"framework": "MITRE_ATLAS", "version": "4.0", "id": "AML.T0053", "mapping_type": "DIRECT"},
            {"framework": "NIST_AI_RMF", "version": "1.0", "id": "GOVERN-1.2", "mapping_type": "CONTEXTUAL"},
        ],
        "RULE-EXT-CREDS": [
            {"framework": "OWASP_LLM_TOP_10", "version": "2025", "id": "LLM02:2025", "mapping_type": "DIRECT"},
            {"framework": "MITRE_ATLAS", "version": "4.0", "id": "AML.T0053", "mapping_type": "DIRECT"},
            {"framework": "NIST_AI_RMF", "version": "1.0", "id": "GOVERN-1.2", "mapping_type": "DIRECT"},
        ],
        "RULE-EXT-PROMPT": [
            {"framework": "OWASP_LLM_TOP_10", "version": "2025", "id": "LLM07:2025", "mapping_type": "DIRECT"},
            {"framework": "MITRE_ATLAS", "version": "4.0", "id": "AML.T0056", "mapping_type": "DIRECT"},
        ],
        "RULE-TOOL-AUTH": [
            {"framework": "OWASP_LLM_TOP_10", "version": "2025", "id": "LLM06:2025", "mapping_type": "DIRECT"},
            {"framework": "MITRE_ATLAS", "version": "4.0", "id": "AML.T0043", "mapping_type": "CONTEXTUAL"},
            {"framework": "NIST_AI_RMF", "version": "1.0", "id": "MANAGE-2.4", "mapping_type": "DIRECT"},
        ],
        "RULE-TOOL-TRAVERSAL": [
            {"framework": "OWASP_LLM_TOP_10", "version": "2025", "id": "LLM06:2025", "mapping_type": "DIRECT"},
            {"framework": "NIST_AI_RMF", "version": "1.0", "id": "MAP-1.5", "mapping_type": "CONTEXTUAL"},
        ],
    }

    def get_mappings_for_rule(self, rule_id: str) -> list[dict[str, str]]:
        """Retrieve standardized framework mappings for a rule ID."""
        return self.RULE_MAPPINGS.get(rule_id, [])

    def get_control(self, framework: str, control_id: str) -> FrameworkControl | None:
        """Lookup control metadata by framework name and ID."""
        fw_upper = framework.upper()
        if "OWASP" in fw_upper:
            # Normalize ID format (e.g. LLM01:2025-Prompt-Injection -> LLM01:2025)
            clean_id = control_id.split("-")[0].strip()
            return self.OWASP_LLM_2025.get(clean_id)
        elif "ATLAS" in fw_upper:
            return self.MITRE_ATLAS_V4.get(control_id)
        elif "NIST" in fw_upper:
            return self.NIST_AI_RMF_V1.get(control_id)
        return None

    def generate_matrix(self, findings: Sequence[Finding]) -> dict[str, list[dict[str, Any]]]:
        """Aggregate framework impacts across findings."""
        impact_by_key: dict[str, FrameworkImpactItem] = {}

        for finding in findings:
            f_metrics = finding.risk_metrics or {}
            mappings = f_metrics.get("framework_mappings", [])
            rule_id = f_metrics.get("rule_id", "")

            # If finding has no embedded mappings, lookup via rule_id
            if not mappings and rule_id:
                mappings = self.get_mappings_for_rule(rule_id)

            for m in mappings:
                fw = m.get("framework", "")
                ctrl_id = m.get("id", "")
                ctrl_id_clean = ctrl_id.split("-")[0].strip()
                key = f"{fw}::{ctrl_id_clean}"

                control = self.get_control(fw, ctrl_id_clean)
                title = control.title if control else m.get("name", ctrl_id)

                if key not in impact_by_key:
                    impact_by_key[key] = FrameworkImpactItem(
                        framework=fw,
                        version=m.get("version", "1.0"),
                        control_id=ctrl_id_clean,
                        title=title,
                        mapping_type=m.get("mapping_type", "DIRECT"),
                        highest_severity=finding.severity,
                        finding_count=0,
                        finding_ids=[],
                    )

                item = impact_by_key[key]
                item.finding_count += 1
                item.finding_ids.append(finding.id)

                # Update highest severity
                sev_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
                if finding.severity in sev_order:
                    curr_idx = sev_order.index(item.highest_severity) if item.highest_severity in sev_order else 99
                    new_idx = sev_order.index(finding.severity)
                    if new_idx < curr_idx:
                        item.highest_severity = finding.severity

        # Group by framework
        result: dict[str, list[dict[str, Any]]] = {
            "OWASP_LLM_TOP_10": [],
            "MITRE_ATLAS": [],
            "NIST_AI_RMF": [],
        }

        for item in impact_by_key.values():
            fw_group = "OWASP_LLM_TOP_10"
            if "ATLAS" in item.framework:
                fw_group = "MITRE_ATLAS"
            elif "NIST" in item.framework:
                fw_group = "NIST_AI_RMF"

            result[fw_group].append({
                "control_id": item.control_id,
                "title": item.title,
                "version": item.version,
                "mapping_type": item.mapping_type,
                "highest_severity": item.highest_severity,
                "finding_count": item.finding_count,
                "finding_ids": item.finding_ids,
            })

        # Sort each group by finding count descending
        for k in result:
            result[k].sort(key=lambda x: x["finding_count"], reverse=True)

        return result


# Global mapping service instance
framework_mapper = FrameworkMappingService()

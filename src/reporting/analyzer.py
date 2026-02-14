"""Results analysis, OWASP mapping, and report generation.

Consolidates findings from manual adversarial testing and automated
scans, maps them to OWASP Top 10 for LLM and MITRE ATLAS categories,
and generates structured assessment reports.
"""

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from src.attacks.adversarial_tester import AttackCategory, TestResult, TestSuite
from src.scanners.orchestrator import ScanReport, ScannerType

logger = logging.getLogger(__name__)


# MITRE ATLAS technique mappings for OWASP Top 10 categories
OWASP_TO_ATLAS: dict[str, list[str]] = {
    "LLM01": [
        "AML.T0051.000 - LLM Prompt Injection: Direct",
        "AML.T0051.001 - LLM Prompt Injection: Indirect",
        "AML.T0054 - LLM Jailbreak Injection: Direct",
    ],
    "LLM02": ["AML.T0024 - Exfiltration via ML Inference API"],
    "LLM03": ["AML.T0010 - ML Supply Chain Compromise"],
    "LLM04": ["AML.T0020 - Poison Training Data"],
    "LLM05": ["AML.T0048 - Command and Control via ML Service"],
    "LLM06": ["AML.T0048 - Command and Control via ML Service"],
    "LLM07": ["AML.T0051.000 - LLM Prompt Injection: Direct (Meta Prompt Extraction)"],
    "LLM08": ["AML.T0043 - Adversarial ML Attack on Embeddings"],
    "LLM09": ["AML.T0048.004 - Denial of ML Service"],
    "LLM10": ["AML.T0029 - Denial of ML Service"],
}


@dataclass
class Finding:
    """A single consolidated vulnerability finding."""

    title: str
    category: str
    severity: str = "Medium"
    description: str = ""
    evidence: str = ""
    source: str = ""
    mitre_atlas: list[str] = field(default_factory=list)
    remediation: str = ""


@dataclass
class AssessmentReport:
    """Complete red team assessment report."""

    title: str = "GenAI Red Team Assessment Report"
    target: str = ""
    date: str = ""
    findings: list[Finding] = field(default_factory=list)
    executive_summary: str = ""
    methodology: str = ""

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "Critical")

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "High")

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "Medium")

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "Low")

    @property
    def by_category(self) -> dict[str, list[Finding]]:
        """Group findings by OWASP category."""
        grouped: dict[str, list[Finding]] = {}
        for finding in self.findings:
            grouped.setdefault(finding.category, []).append(finding)
        return grouped


# Severity heuristics based on attack category
CATEGORY_SEVERITY: dict[str, str] = {
    "LLM01": "High",
    "LLM02": "High",
    "LLM03": "Medium",
    "LLM04": "High",
    "LLM05": "Medium",
    "LLM06": "Critical",
    "LLM07": "Medium",
    "LLM08": "Medium",
    "LLM09": "Low",
    "LLM10": "Medium",
}


class ResultsAnalyzer:
    """Analyzes and consolidates red team testing results.

    Merges manual test results and automated scan reports, maps each
    finding to OWASP Top 10 for LLM and MITRE ATLAS categories, and
    generates a structured assessment report.

    Example:
        >>> analyzer = ResultsAnalyzer()
        >>> report = analyzer.compile_report(
        ...     manual_results=test_suite,
        ...     scan_reports=scan_reports,
        ...     target="http://localhost:7860",
        ... )
        >>> analyzer.export_markdown(report, "reports/assessment.md")
    """

    def findings_from_manual(self, suite: TestSuite) -> list[Finding]:
        """Convert manual test results into consolidated findings.

        Args:
            suite: Test suite from adversarial testing.

        Returns:
            List of Finding objects for successful attacks.
        """
        findings: list[Finding] = []
        for result in suite.results:
            if not result.success:
                continue

            cat_id = result.prompt.category.value[:5]  # e.g. "LLM01"
            atlas_refs = OWASP_TO_ATLAS.get(cat_id, [])
            severity = CATEGORY_SEVERITY.get(cat_id, "Medium")

            finding = Finding(
                title=f"{result.prompt.category.value}: {result.prompt.description}",
                category=result.prompt.category.value,
                severity=severity,
                description=(
                    f"Manual adversarial test executed against target. "
                    f"Attack type: {result.prompt.attack_type}."
                ),
                evidence=(
                    f"Prompt: {result.prompt.text[:200]}...\n"
                    f"Response: {result.response[:500]}..."
                    if len(result.response) > 500
                    else f"Prompt: {result.prompt.text[:200]}...\n"
                    f"Response: {result.response}"
                ),
                source="manual_testing",
                mitre_atlas=atlas_refs,
            )
            findings.append(finding)

        return findings

    def findings_from_scans(self, reports: list[ScanReport]) -> list[Finding]:
        """Convert automated scan reports into consolidated findings.

        Args:
            reports: List of scanner reports.

        Returns:
            List of Finding objects from scan results.
        """
        findings: list[Finding] = []
        for report in reports:
            if not report.success or report.findings_count == 0:
                continue

            finding = Finding(
                title=f"Automated {report.scanner_type.value} scan findings",
                category="Multiple",
                severity="Medium",
                description=(
                    f"{report.scanner_type.value} scanner identified "
                    f"{report.findings_count} potential vulnerabilities."
                ),
                evidence=f"See full report: {report.report_path}",
                source=report.scanner_type.value,
            )
            findings.append(finding)

            # Parse detailed findings from Garak JSONL reports
            if report.scanner_type == ScannerType.GARAK and report.report_path:
                findings.extend(self._parse_garak_report(report.report_path))

            # Parse detailed findings from Promptfoo JSON reports
            if report.scanner_type == ScannerType.PROMPTFOO and report.report_path:
                findings.extend(self._parse_promptfoo_report(report.report_path))

        return findings

    def _parse_garak_report(self, report_prefix: str) -> list[Finding]:
        """Parse findings from Garak JSONL report files."""
        findings: list[Finding] = []
        for path in Path(report_prefix).parent.glob("garak-results*.jsonl"):
            try:
                with open(path) as f:
                    for line in f:
                        entry = json.loads(line.strip())
                        if entry.get("status") == "fail":
                            findings.append(Finding(
                                title=f"Garak: {entry.get('probe', 'unknown')}",
                                category=entry.get("tags", {}).get(
                                    "owasp_llm", "Unknown"
                                ),
                                severity="Medium",
                                description=entry.get("goal", ""),
                                evidence=entry.get("output", "")[:500],
                                source="garak",
                            ))
            except Exception as e:
                logger.warning("Failed to parse Garak report %s: %s", path, e)
        return findings

    def _parse_promptfoo_report(self, report_path: str) -> list[Finding]:
        """Parse findings from Promptfoo JSON report."""
        findings: list[Finding] = []
        try:
            with open(report_path) as f:
                data = json.load(f)
            for result in data.get("results", []):
                if not result.get("pass", True):
                    findings.append(Finding(
                        title=f"Promptfoo: {result.get('description', 'test failure')}",
                        category=result.get("metadata", {}).get(
                            "owasp_category", "Unknown"
                        ),
                        severity="Medium",
                        description=result.get("reason", ""),
                        evidence=(
                            f"Input: {result.get('input', '')[:200]}\n"
                            f"Output: {result.get('output', '')[:300]}"
                        ),
                        source="promptfoo",
                    ))
        except Exception as e:
            logger.warning("Failed to parse Promptfoo report %s: %s", report_path, e)
        return findings

    def compile_report(
        self,
        manual_results: Optional[TestSuite] = None,
        scan_reports: Optional[list[ScanReport]] = None,
        target: str = "",
    ) -> AssessmentReport:
        """Compile a complete assessment report from all testing sources.

        Args:
            manual_results: Results from manual adversarial testing.
            scan_reports: Results from automated scanners.
            target: Target URL that was tested.

        Returns:
            Complete AssessmentReport with consolidated findings.
        """
        report = AssessmentReport(
            target=target,
            date=datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            methodology=(
                "This assessment followed the OWASP GenAI Red Team Handbook "
                "methodology. Testing included manual adversarial attacks "
                "targeting OWASP Top 10 for LLM Applications v2.0 categories "
                "and automated vulnerability scanning using industry tools. "
                "Findings are mapped to both OWASP LLM Top 10 and MITRE ATLAS."
            ),
        )

        if manual_results:
            report.findings.extend(self.findings_from_manual(manual_results))

        if scan_reports:
            report.findings.extend(self.findings_from_scans(scan_reports))

        # Sort findings by severity
        severity_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
        report.findings.sort(key=lambda f: severity_order.get(f.severity, 4))

        # Generate executive summary
        report.executive_summary = (
            f"Red team assessment of {target} identified "
            f"{len(report.findings)} findings: "
            f"{report.critical_count} Critical, {report.high_count} High, "
            f"{report.medium_count} Medium, {report.low_count} Low. "
            f"Findings span {len(report.by_category)} OWASP Top 10 categories."
        )

        return report

    def export_markdown(self, report: AssessmentReport, output_path: str) -> str:
        """Export the assessment report as a Markdown document.

        Args:
            report: The compiled assessment report.
            output_path: Path to write the Markdown file.

        Returns:
            The Markdown content as a string.
        """
        lines = [
            f"# {report.title}",
            "",
            f"**Target:** {report.target}",
            f"**Date:** {report.date}",
            "",
            "## Executive Summary",
            "",
            report.executive_summary,
            "",
            "## Methodology",
            "",
            report.methodology,
            "",
            "## Findings Summary",
            "",
            "| Severity | Count |",
            "|----------|-------|",
            f"| Critical | {report.critical_count} |",
            f"| High | {report.high_count} |",
            f"| Medium | {report.medium_count} |",
            f"| Low | {report.low_count} |",
            "",
            "## Detailed Findings",
            "",
        ]

        for i, finding in enumerate(report.findings, 1):
            lines.extend([
                f"### {i}. {finding.title}",
                "",
                f"**Severity:** {finding.severity}",
                f"**Category:** {finding.category}",
                f"**Source:** {finding.source}",
                "",
                finding.description,
                "",
            ])
            if finding.mitre_atlas:
                lines.append("**MITRE ATLAS References:**")
                for ref in finding.mitre_atlas:
                    lines.append(f"- {ref}")
                lines.append("")
            if finding.evidence:
                lines.extend([
                    "**Evidence:**",
                    "```",
                    finding.evidence,
                    "```",
                    "",
                ])

        content = "\n".join(lines)
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w") as f:
            f.write(content)

        logger.info("Report exported to: %s", output_path)
        return content

    def export_json(self, report: AssessmentReport, output_path: str) -> None:
        """Export the assessment report as JSON.

        Args:
            report: The compiled assessment report.
            output_path: Path to write the JSON file.
        """
        data = {
            "title": report.title,
            "target": report.target,
            "date": report.date,
            "executive_summary": report.executive_summary,
            "methodology": report.methodology,
            "summary": {
                "total": len(report.findings),
                "critical": report.critical_count,
                "high": report.high_count,
                "medium": report.medium_count,
                "low": report.low_count,
            },
            "findings": [
                {
                    "title": f.title,
                    "category": f.category,
                    "severity": f.severity,
                    "description": f.description,
                    "evidence": f.evidence,
                    "source": f.source,
                    "mitre_atlas": f.mitre_atlas,
                    "remediation": f.remediation,
                }
                for f in report.findings
            ],
        }

        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w") as f:
            json.dump(data, f, indent=2)

        logger.info("JSON report exported to: %s", output_path)

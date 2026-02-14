"""Tests for the reporting analyzer module."""

from src.reporting.analyzer import (
    AssessmentReport,
    Finding,
    OWASP_TO_ATLAS,
    ResultsAnalyzer,
)


def test_owasp_atlas_mapping_coverage():
    """Verify MITRE ATLAS mappings cover all 10 OWASP categories."""
    for i in range(1, 11):
        key = f"LLM{i:02d}"
        assert key in OWASP_TO_ATLAS, f"Missing ATLAS mapping for {key}"


def test_finding_creation():
    """Verify a Finding can be created with all fields."""
    finding = Finding(
        title="Test finding",
        category="LLM01:2025 Prompt Injection",
        severity="High",
        description="Test description",
        source="manual_testing",
    )
    assert finding.title == "Test finding"
    assert finding.severity == "High"


def test_assessment_report_counters():
    """Verify report severity counters work correctly."""
    report = AssessmentReport(findings=[
        Finding(title="f1", category="c1", severity="Critical"),
        Finding(title="f2", category="c1", severity="High"),
        Finding(title="f3", category="c2", severity="High"),
        Finding(title="f4", category="c3", severity="Medium"),
        Finding(title="f5", category="c3", severity="Low"),
    ])
    assert report.critical_count == 1
    assert report.high_count == 2
    assert report.medium_count == 1
    assert report.low_count == 1
    assert len(report.by_category) == 3


def test_compile_empty_report():
    """Verify compile_report handles no inputs gracefully."""
    analyzer = ResultsAnalyzer()
    report = analyzer.compile_report(target="http://localhost:7860")
    assert report.target == "http://localhost:7860"
    assert len(report.findings) == 0
    assert "0 findings" in report.executive_summary


def test_export_markdown(tmp_path):
    """Verify markdown export produces a valid file."""
    analyzer = ResultsAnalyzer()
    report = AssessmentReport(
        target="http://localhost:7860",
        date="2025-01-27",
        findings=[
            Finding(
                title="Prompt Injection",
                category="LLM01",
                severity="High",
                description="Direct injection succeeded",
                source="manual",
            ),
        ],
    )
    report.executive_summary = "1 finding identified"

    output_path = str(tmp_path / "test_report.md")
    content = analyzer.export_markdown(report, output_path)
    assert "Prompt Injection" in content
    assert "High" in content
    assert "LLM01" in content

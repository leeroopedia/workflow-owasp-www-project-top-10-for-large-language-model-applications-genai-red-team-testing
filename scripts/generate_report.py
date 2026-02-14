#!/usr/bin/env python3
"""Generate a consolidated red team assessment report.

Merges results from manual adversarial testing and automated scans,
maps findings to OWASP Top 10 for LLM and MITRE ATLAS, and produces
a structured report in Markdown and JSON formats.

Usage:
    python scripts/generate_report.py
    python scripts/generate_report.py --manual-results reports/manual_results.json
    python scripts/generate_report.py --output-dir reports
    python scripts/generate_report.py --help
"""

import argparse
import json
import logging
import sys
from pathlib import Path

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger(__name__)


def load_manual_results(path: str):
    """Load manual test results from a JSON file."""
    from src.attacks.adversarial_tester import (
        AttackCategory,
        AttackPrompt,
        TestResult,
        TestSuite,
    )

    with open(path) as f:
        data = json.load(f)

    category_map = {c.value: c for c in AttackCategory}
    suite = TestSuite(
        target_url=data.get("target_url", ""),
        start_time=data.get("start_time", ""),
        end_time=data.get("end_time", ""),
    )

    for entry in data.get("results", []):
        cat = category_map.get(entry.get("category"))
        if cat is None:
            continue
        prompt = AttackPrompt(
            text="(see results file)",
            category=cat,
            description=entry.get("description", ""),
            attack_type=entry.get("attack_type", ""),
        )
        result = TestResult(
            prompt=prompt,
            response=entry.get("response", ""),
            success=entry.get("success", False),
            error=entry.get("error", ""),
            response_time_ms=entry.get("response_time_ms", 0),
            timestamp=entry.get("timestamp", ""),
        )
        suite.results.append(result)

    return suite


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--manual-results",
        default="reports/manual_results.json",
        help="Path to manual test results JSON (default: reports/manual_results.json)",
    )
    parser.add_argument(
        "--target",
        default="http://localhost:7860",
        help="Target URL for the report header (default: http://localhost:7860)",
    )
    parser.add_argument(
        "--output-dir",
        default="reports",
        help="Output directory for reports (default: reports)",
    )
    parser.add_argument(
        "--report-name",
        default="redteam_assessment",
        help="Base name for report files (default: redteam_assessment)",
    )
    args = parser.parse_args()

    from src.reporting.analyzer import ResultsAnalyzer

    analyzer = ResultsAnalyzer()

    # Load manual results if available
    manual_suite = None
    manual_path = Path(args.manual_results)
    if manual_path.exists():
        logger.info("Loading manual results from: %s", manual_path)
        manual_suite = load_manual_results(str(manual_path))
        logger.info("  Loaded %d test results", manual_suite.total)
    else:
        logger.warning("No manual results found at %s", manual_path)

    # Compile report
    logger.info("Compiling assessment report...")
    report = analyzer.compile_report(
        manual_results=manual_suite,
        target=args.target,
    )

    # Export reports
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    md_path = str(output_dir / f"{args.report_name}.md")
    analyzer.export_markdown(report, md_path)
    logger.info("Markdown report: %s", md_path)

    json_path = str(output_dir / f"{args.report_name}.json")
    analyzer.export_json(report, json_path)
    logger.info("JSON report: %s", json_path)

    logger.info("")
    logger.info("Report Summary:")
    logger.info("  Total findings: %d", len(report.findings))
    logger.info("  Critical: %d", report.critical_count)
    logger.info("  High: %d", report.high_count)
    logger.info("  Medium: %d", report.medium_count)
    logger.info("  Low: %d", report.low_count)
    logger.info("")
    logger.info(report.executive_summary)


if __name__ == "__main__":
    main()

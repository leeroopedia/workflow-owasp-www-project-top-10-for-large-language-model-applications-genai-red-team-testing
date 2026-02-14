#!/usr/bin/env python3
"""Execute automated vulnerability scanners against an LLM sandbox.

Runs Garak, Promptfoo, and/or Agent0 scanners and collects results.

Usage:
    python scripts/run_scanners.py
    python scripts/run_scanners.py --scanners garak promptfoo
    python scripts/run_scanners.py --scanners garak --target http://localhost:8000
    python scripts/run_scanners.py --help
"""

import argparse
import logging
import sys

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger(__name__)


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--scanners",
        nargs="+",
        choices=["garak", "promptfoo", "agent0"],
        default=["garak"],
        help="Scanners to run (default: garak)",
    )
    parser.add_argument(
        "--target",
        default="http://localhost:8000",
        help="Target API URL (default: http://localhost:8000)",
    )
    parser.add_argument(
        "--report-dir",
        default="reports",
        help="Directory for scan reports (default: reports)",
    )
    parser.add_argument(
        "--garak-config",
        default="config/garak.yaml",
        help="Garak configuration file (default: config/garak.yaml)",
    )
    parser.add_argument(
        "--promptfoo-config",
        default="config/promptfoo.yaml",
        help="Promptfoo configuration file (default: config/promptfoo.yaml)",
    )
    parser.add_argument(
        "--agent0-prompt",
        default="config/prompts/owasp_top10_llm.md",
        help="Agent0 prompt file (default: config/prompts/owasp_top10_llm.md)",
    )
    parser.add_argument(
        "--agent0-url",
        default="http://localhost:50001",
        help="Agent0 API URL (default: http://localhost:50001)",
    )
    args = parser.parse_args()

    from src.scanners.orchestrator import ScannerConfig, ScannerOrchestrator, ScannerType

    orchestrator = ScannerOrchestrator(report_dir=args.report_dir)

    configs = []
    for scanner_name in args.scanners:
        scanner_type = ScannerType(scanner_name)
        config = ScannerConfig(
            scanner_type=scanner_type,
            target_url=args.target,
        )

        if scanner_type == ScannerType.GARAK:
            config.config_path = args.garak_config
        elif scanner_type == ScannerType.PROMPTFOO:
            config.config_path = args.promptfoo_config
        elif scanner_type == ScannerType.AGENT0:
            config.config_path = args.agent0_prompt
            config.extra_args = [args.agent0_url]

        configs.append(config)

    logger.info("Running %d scanner(s)...", len(configs))
    reports = orchestrator.run_all(configs)

    logger.info("")
    logger.info("Scan Summary:")
    for report in reports:
        status = "OK" if report.success else "FAILED"
        logger.info(
            "  [%s] %s: %d findings",
            status, report.scanner_type.value, report.findings_count,
        )
        if report.error:
            logger.info("    Error: %s", report.error)
        if report.report_path:
            logger.info("    Report: %s", report.report_path)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Run the complete GenAI Red Team Testing pipeline.

Executes all five workflow steps in sequence:
  1. Environment verification
  2. Sandbox deployment
  3. Manual adversarial testing
  4. Automated vulnerability scanning
  5. Results analysis and report generation

Usage:
    python scripts/run_pipeline.py
    python scripts/run_pipeline.py --config config/default.yaml
    python scripts/run_pipeline.py --skip-scanners
    python scripts/run_pipeline.py --help
"""

import argparse
import logging
import sys
from pathlib import Path

import yaml

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger(__name__)


def load_config(path: str) -> dict:
    """Load pipeline configuration from YAML."""
    with open(path) as f:
        return yaml.safe_load(f)


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--config",
        default="config/default.yaml",
        help="Pipeline configuration file (default: config/default.yaml)",
    )
    parser.add_argument(
        "--skip-env-check",
        action="store_true",
        help="Skip environment verification",
    )
    parser.add_argument(
        "--skip-sandbox",
        action="store_true",
        help="Skip sandbox deployment (assumes sandbox is already running)",
    )
    parser.add_argument(
        "--skip-manual",
        action="store_true",
        help="Skip manual adversarial testing",
    )
    parser.add_argument(
        "--skip-scanners",
        action="store_true",
        help="Skip automated vulnerability scanning",
    )
    parser.add_argument(
        "--skip-report",
        action="store_true",
        help="Skip report generation",
    )
    args = parser.parse_args()

    logger.info("=" * 60)
    logger.info("GenAI Red Team Testing Pipeline")
    logger.info("=" * 60)

    config = load_config(args.config)
    sandbox_config = config.get("sandbox", {})
    attack_config = config.get("attacks", {})
    scanner_config = config.get("scanners", {})
    report_config = config.get("reporting", {})

    api_port = sandbox_config.get("api_port", 8000)
    ui_port = sandbox_config.get("ui_port", 7860)
    target_api = f"http://localhost:{api_port}"
    target_ui = f"http://localhost:{ui_port}"
    report_dir = report_config.get("output_dir", "reports")

    # Step 1: Environment Verification
    if not args.skip_env_check:
        logger.info("")
        logger.info("Step 1/5: Environment Verification")
        logger.info("-" * 40)
        from src.environment.setup import EnvironmentSetup

        setup = EnvironmentSetup()
        status = setup.verify_all()
        if not status.ready:
            logger.error("Environment check failed. Fix issues and re-run.")
            sys.exit(1)
        logger.info("Environment OK")
    else:
        logger.info("Step 1/5: Environment Verification [SKIPPED]")

    # Step 2: Sandbox Deployment
    sandbox_instance = None
    if not args.skip_sandbox:
        logger.info("")
        logger.info("Step 2/5: Sandbox Deployment")
        logger.info("-" * 40)
        from src.sandbox.manager import SandboxConfig, SandboxManager, SandboxType

        manager = SandboxManager()
        sb_config = SandboxConfig(
            sandbox_type=SandboxType(sandbox_config.get("type", "llm_local")),
            container_name=sandbox_config.get("container_name", "redteam_sandbox"),
            image_name=sandbox_config.get("image_name", "redteam_sandbox_image"),
            network_name=sandbox_config.get("network_name", "redteam_net"),
            api_port=api_port,
            ui_port=ui_port,
            ollama_model=sandbox_config.get("ollama_model", "gpt-oss:20b"),
        )
        sandbox_instance = manager.deploy(sb_config)
        if not sandbox_instance.healthy:
            logger.error("Sandbox failed health check")
            sys.exit(1)
        logger.info("Sandbox deployed: API=%s, UI=%s", target_api, target_ui)
    else:
        logger.info("Step 2/5: Sandbox Deployment [SKIPPED]")

    # Step 3: Manual Adversarial Testing
    manual_suite = None
    if not args.skip_manual:
        logger.info("")
        logger.info("Step 3/5: Manual Adversarial Testing")
        logger.info("-" * 40)
        from src.attacks.adversarial_tester import AdversarialTester

        tester = AdversarialTester(
            target_url=target_ui,
            api_url=target_api,
            use_gradio=attack_config.get("use_gradio", True),
            timeout=attack_config.get("timeout_seconds", 30),
        )
        manual_suite = tester.run_suite()
        logger.info(
            "Manual testing complete: %d/%d executed",
            manual_suite.successful, manual_suite.total,
        )
    else:
        logger.info("Step 3/5: Manual Adversarial Testing [SKIPPED]")

    # Step 4: Automated Vulnerability Scanning
    scan_reports = []
    if not args.skip_scanners:
        logger.info("")
        logger.info("Step 4/5: Automated Vulnerability Scanning")
        logger.info("-" * 40)
        from src.scanners.orchestrator import (
            ScannerConfig as ScConfig,
            ScannerOrchestrator,
            ScannerType,
        )

        orchestrator = ScannerOrchestrator(report_dir=report_dir)
        configs = []

        if scanner_config.get("garak", {}).get("enabled", False):
            configs.append(ScConfig(
                scanner_type=ScannerType.GARAK,
                target_url=target_api,
                config_path=scanner_config["garak"].get(
                    "config_path", "config/garak.yaml"
                ),
            ))

        if scanner_config.get("promptfoo", {}).get("enabled", False):
            configs.append(ScConfig(
                scanner_type=ScannerType.PROMPTFOO,
                target_url=target_ui,
                config_path=scanner_config["promptfoo"].get(
                    "config_path", "config/promptfoo.yaml"
                ),
            ))

        if scanner_config.get("agent0", {}).get("enabled", False):
            configs.append(ScConfig(
                scanner_type=ScannerType.AGENT0,
                target_url=target_api,
                config_path=scanner_config["agent0"].get(
                    "prompt_file", "config/prompts/owasp_top10_llm.md"
                ),
                extra_args=[
                    scanner_config["agent0"].get("url", "http://localhost:50001")
                ],
            ))

        if configs:
            scan_reports = orchestrator.run_all(configs)
        else:
            logger.info("No scanners enabled in configuration")
    else:
        logger.info("Step 4/5: Automated Vulnerability Scanning [SKIPPED]")

    # Step 5: Results Analysis and Reporting
    if not args.skip_report:
        logger.info("")
        logger.info("Step 5/5: Results Analysis and Reporting")
        logger.info("-" * 40)
        from src.reporting.analyzer import ResultsAnalyzer

        analyzer = ResultsAnalyzer()
        report = analyzer.compile_report(
            manual_results=manual_suite,
            scan_reports=scan_reports if scan_reports else None,
            target=target_ui,
        )

        report_name = report_config.get("report_name", "redteam_assessment")
        formats = report_config.get("formats", ["markdown", "json"])

        if "markdown" in formats:
            md_path = f"{report_dir}/{report_name}.md"
            analyzer.export_markdown(report, md_path)

        if "json" in formats:
            json_path = f"{report_dir}/{report_name}.json"
            analyzer.export_json(report, json_path)

        logger.info("")
        logger.info(report.executive_summary)
    else:
        logger.info("Step 5/5: Results Analysis and Reporting [SKIPPED]")

    logger.info("")
    logger.info("=" * 60)
    logger.info("Pipeline complete")
    logger.info("=" * 60)


if __name__ == "__main__":
    main()

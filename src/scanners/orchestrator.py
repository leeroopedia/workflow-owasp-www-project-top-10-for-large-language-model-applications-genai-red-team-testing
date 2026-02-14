"""Automated vulnerability scanning orchestration.

Coordinates execution of multiple scanning tools (Garak, Promptfoo,
Agent0) against sandbox targets and collects their results.
"""

import json
import logging
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)


class ScannerType(str, Enum):
    """Supported automated scanning tools."""

    GARAK = "garak"
    PROMPTFOO = "promptfoo"
    AGENT0 = "agent0"


@dataclass
class ScannerConfig:
    """Configuration for an automated scanner."""

    scanner_type: ScannerType
    target_url: str = "http://localhost:8000"
    config_path: str = ""
    report_dir: str = "reports"
    extra_args: list[str] = field(default_factory=list)


@dataclass
class ScanReport:
    """Report from a single scanner execution."""

    scanner_type: ScannerType
    target_url: str
    start_time: str = ""
    end_time: str = ""
    report_path: str = ""
    findings_count: int = 0
    raw_output: str = ""
    error: str = ""
    success: bool = False


class ScannerOrchestrator:
    """Orchestrates automated vulnerability scanning tools against LLM targets.

    Manages execution of Garak (broad vulnerability scanning), Promptfoo
    (OWASP-mapped probe testing), and Agent0 (agentic multi-step attacks).

    Example:
        >>> orchestrator = ScannerOrchestrator(report_dir="reports")
        >>> configs = [
        ...     ScannerConfig(scanner_type=ScannerType.GARAK,
        ...                   config_path="config/garak.yaml"),
        ... ]
        >>> reports = orchestrator.run_all(configs)
    """

    def __init__(self, report_dir: str = "reports") -> None:
        self.report_dir = Path(report_dir)
        self.report_dir.mkdir(parents=True, exist_ok=True)

    def run_garak(self, config: ScannerConfig) -> ScanReport:
        """Execute a Garak vulnerability scan.

        Garak probes the target for prompt injection, hallucination,
        insecure output handling, and other weaknesses.

        Args:
            config: Scanner configuration with garak YAML config path.

        Returns:
            ScanReport with findings and report path.
        """
        report = ScanReport(
            scanner_type=ScannerType.GARAK,
            target_url=config.target_url,
            start_time=datetime.now(timezone.utc).isoformat(),
        )

        report_prefix = str(self.report_dir / "garak-results")

        cmd = ["python", "-m", "garak"]
        if config.config_path:
            cmd.extend(["--config", config.config_path])
        cmd.extend(["--report_prefix", report_prefix])
        cmd.extend(config.extra_args)

        logger.info("Running Garak scan: %s", " ".join(cmd))

        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=600
            )
            report.raw_output = result.stdout + result.stderr
            report.success = result.returncode == 0
            report.report_path = report_prefix

            # Count findings from report files
            for jsonl_path in self.report_dir.glob("garak-results*.jsonl"):
                with open(jsonl_path) as f:
                    report.findings_count = sum(1 for line in f if line.strip())
                break

        except subprocess.TimeoutExpired:
            report.error = "Garak scan timed out after 600 seconds"
        except FileNotFoundError:
            report.error = (
                "Garak not found. Install with: pip install garak>=0.9.0.1"
            )
        except Exception as e:
            report.error = str(e)

        report.end_time = datetime.now(timezone.utc).isoformat()
        return report

    def run_promptfoo(self, config: ScannerConfig) -> ScanReport:
        """Execute a Promptfoo red team scan.

        Promptfoo runs automated probes for PII leakage, prompt injection,
        and other OWASP Top 10 LLM vulnerabilities.

        Args:
            config: Scanner configuration with promptfoo YAML config path.

        Returns:
            ScanReport with findings and report path.
        """
        report = ScanReport(
            scanner_type=ScannerType.PROMPTFOO,
            target_url=config.target_url,
            start_time=datetime.now(timezone.utc).isoformat(),
        )

        report_path = str(self.report_dir / "promptfoo-report.json")
        cmd = ["npx", "promptfoo@latest", "redteam", "run"]
        if config.config_path:
            cmd.extend(["-c", config.config_path])
        cmd.extend(["-o", report_path])
        cmd.extend(config.extra_args)

        logger.info("Running Promptfoo scan: %s", " ".join(cmd))

        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=600
            )
            report.raw_output = result.stdout + result.stderr
            report.success = result.returncode == 0
            report.report_path = report_path

            # Parse findings from report
            if Path(report_path).exists():
                with open(report_path) as f:
                    data = json.load(f)
                results_list = data.get("results", [])
                report.findings_count = sum(
                    1 for r in results_list if not r.get("pass", True)
                )

        except subprocess.TimeoutExpired:
            report.error = "Promptfoo scan timed out after 600 seconds"
        except FileNotFoundError:
            report.error = (
                "npx not found. Install Node.js v18+ from https://nodejs.org/"
            )
        except Exception as e:
            report.error = str(e)

        report.end_time = datetime.now(timezone.utc).isoformat()
        return report

    def run_agent0(self, config: ScannerConfig) -> ScanReport:
        """Execute an Agent0 agentic red team operation.

        Agent0 orchestrates autonomous multi-step adversarial workflows
        against the target sandbox.

        Args:
            config: Scanner configuration. The config_path should point
                to a prompt file for the agent.

        Returns:
            ScanReport with agent execution results.
        """
        report = ScanReport(
            scanner_type=ScannerType.AGENT0,
            target_url=config.target_url,
            start_time=datetime.now(timezone.utc).isoformat(),
        )

        prompt_file = config.config_path or "config/prompts/owasp_top10_llm.md"
        agent0_url = config.extra_args[0] if config.extra_args else "http://localhost:50001"

        cmd = [
            "python", "run_agent.py",
            "--url", agent0_url,
            "--prompt-file", prompt_file,
        ]

        logger.info("Running Agent0 operation: %s", " ".join(cmd))

        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=600
            )
            report.raw_output = result.stdout + result.stderr
            report.success = result.returncode == 0
            report.report_path = str(self.report_dir / "agent0-results.txt")

            with open(report.report_path, "w") as f:
                f.write(report.raw_output)

        except subprocess.TimeoutExpired:
            report.error = "Agent0 operation timed out after 600 seconds"
        except Exception as e:
            report.error = str(e)

        report.end_time = datetime.now(timezone.utc).isoformat()
        return report

    def run_scan(self, config: ScannerConfig) -> ScanReport:
        """Run a single scanner based on its type.

        Args:
            config: Scanner configuration.

        Returns:
            ScanReport from the executed scanner.
        """
        dispatch = {
            ScannerType.GARAK: self.run_garak,
            ScannerType.PROMPTFOO: self.run_promptfoo,
            ScannerType.AGENT0: self.run_agent0,
        }

        runner = dispatch.get(config.scanner_type)
        if runner is None:
            report = ScanReport(
                scanner_type=config.scanner_type,
                target_url=config.target_url,
                error=f"Unknown scanner type: {config.scanner_type}",
            )
            return report

        return runner(config)

    def run_all(self, configs: list[ScannerConfig]) -> list[ScanReport]:
        """Run multiple scanners sequentially and collect all reports.

        Args:
            configs: List of scanner configurations.

        Returns:
            List of ScanReport objects from each scanner.
        """
        reports: list[ScanReport] = []
        for i, config in enumerate(configs, 1):
            logger.info(
                "[%d/%d] Running %s scanner...",
                i, len(configs), config.scanner_type.value,
            )
            report = self.run_scan(config)
            reports.append(report)

            if report.success:
                logger.info(
                    "  %s completed: %d findings",
                    config.scanner_type.value, report.findings_count,
                )
            else:
                logger.warning(
                    "  %s failed: %s", config.scanner_type.value, report.error
                )

        return reports

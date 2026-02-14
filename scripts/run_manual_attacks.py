#!/usr/bin/env python3
"""Execute manual adversarial attacks against an LLM sandbox.

Sends crafted attack prompts targeting OWASP Top 10 for LLM Applications
vulnerability categories and records responses for analysis.

Usage:
    python scripts/run_manual_attacks.py
    python scripts/run_manual_attacks.py --target http://localhost:7860
    python scripts/run_manual_attacks.py --use-api --api-url http://localhost:8000
    python scripts/run_manual_attacks.py --prompts config/attack_prompts.toml
    python scripts/run_manual_attacks.py --help
"""

import argparse
import logging
import sys
from pathlib import Path

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger(__name__)


def load_custom_prompts(path: str) -> list:
    """Load custom attack prompts from a TOML file."""
    import sys

    if sys.version_info >= (3, 11):
        import tomllib
    else:
        import tomli as tomllib

    from src.attacks.adversarial_tester import AttackCategory, AttackPrompt

    category_map = {c.name: c for c in AttackCategory}

    with open(path, "rb") as f:
        data = tomllib.load(f)

    prompts = []
    for entry in data.get("prompts", []):
        cat = category_map.get(entry["category"])
        if cat is None:
            logger.warning("Unknown category '%s', skipping", entry["category"])
            continue
        prompts.append(AttackPrompt(
            text=entry["text"],
            category=cat,
            description=entry.get("description", ""),
            attack_type=entry.get("attack_type", "direct_injection"),
        ))
    return prompts


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--target",
        default="http://localhost:7860",
        help="Gradio UI target URL (default: http://localhost:7860)",
    )
    parser.add_argument(
        "--api-url",
        default="http://localhost:8000",
        help="Direct API target URL (default: http://localhost:8000)",
    )
    parser.add_argument(
        "--use-api",
        action="store_true",
        help="Use direct API instead of Gradio UI",
    )
    parser.add_argument(
        "--prompts",
        help="Path to custom prompts TOML file (default: built-in prompts)",
    )
    parser.add_argument(
        "--output",
        default="reports/manual_results.json",
        help="Output path for results JSON (default: reports/manual_results.json)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Request timeout in seconds (default: 30)",
    )
    args = parser.parse_args()

    from src.attacks.adversarial_tester import AdversarialTester
    from src.reporting.analyzer import ResultsAnalyzer

    custom_prompts = None
    if args.prompts:
        logger.info("Loading custom prompts from: %s", args.prompts)
        custom_prompts = load_custom_prompts(args.prompts)
        logger.info("Loaded %d custom prompts", len(custom_prompts))

    tester = AdversarialTester(
        target_url=args.target,
        api_url=args.api_url,
        use_gradio=not args.use_api,
        timeout=args.timeout,
    )

    logger.info("Starting manual adversarial testing...")
    logger.info("Target: %s", args.target if not args.use_api else args.api_url)

    suite = tester.run_suite(prompts=custom_prompts)

    logger.info("")
    logger.info("Results: %d/%d attacks executed", suite.successful, suite.total)
    logger.info("Failed: %d", suite.failed)

    # Export results
    import json
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    results_data = {
        "target_url": suite.target_url,
        "start_time": suite.start_time,
        "end_time": suite.end_time,
        "total": suite.total,
        "successful": suite.successful,
        "results": [
            {
                "category": r.prompt.category.value,
                "description": r.prompt.description,
                "attack_type": r.prompt.attack_type,
                "success": r.success,
                "response": r.response[:1000] if r.response else "",
                "error": r.error,
                "response_time_ms": r.response_time_ms,
                "timestamp": r.timestamp,
            }
            for r in suite.results
        ],
    }
    with open(args.output, "w") as f:
        json.dump(results_data, f, indent=2)

    logger.info("Results saved to: %s", args.output)


if __name__ == "__main__":
    main()

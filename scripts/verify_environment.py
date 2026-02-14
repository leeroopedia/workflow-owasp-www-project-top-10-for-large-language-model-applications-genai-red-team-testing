#!/usr/bin/env python3
"""Verify that the red team testing environment is properly configured.

Usage:
    python scripts/verify_environment.py
    python scripts/verify_environment.py --init-podman
"""

import argparse
import logging
import sys

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)
logger = logging.getLogger(__name__)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Verify the GenAI red team testing environment.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--init-podman",
        action="store_true",
        help="Initialize Podman machine (macOS only)",
    )
    args = parser.parse_args()

    from src.environment.setup import EnvironmentSetup
    from src.environment.toolchain import ToolchainVerifier

    setup = EnvironmentSetup()
    verifier = ToolchainVerifier()

    logger.info("Checking required tools...")
    status = setup.verify_all()

    logger.info("")
    logger.info("Platform: %s", status.platform)
    logger.info("Tools checked: %d", len(status.tools))

    if status.missing_required:
        logger.error("")
        logger.error("Missing required tools:")
        for tool in status.missing_required:
            logger.error("  - %s: %s", tool.name, tool.error)
        logger.error("")
        logger.error("Install missing tools and re-run this script.")
        sys.exit(1)

    logger.info("")
    logger.info("Checking Python version...")
    if not verifier.check_python_version("3.10"):
        logger.error("Python 3.10+ is required")
        sys.exit(1)
    logger.info("  Python version OK")

    logger.info("")
    logger.info("Checking Ollama service...")
    if verifier.check_ollama_running():
        logger.info("  Ollama is running")
    else:
        logger.warning("  Ollama is not running. Start it with: ollama serve")

    if args.init_podman:
        logger.info("")
        logger.info("Initializing Podman machine...")
        if not setup.initialize_podman():
            logger.error("Failed to initialize Podman machine")
            sys.exit(1)

    logger.info("")
    logger.info("Environment verification complete. Ready for red team testing.")


if __name__ == "__main__":
    main()

"""Toolchain version verification utilities.

Provides fine-grained version checking for required tools beyond
simple availability checks.
"""

import logging
import re
import subprocess
from typing import Optional

logger = logging.getLogger(__name__)


class ToolchainVerifier:
    """Verifies that installed tools meet minimum version requirements.

    Example:
        >>> verifier = ToolchainVerifier()
        >>> verifier.check_python_version("3.10")
        True
    """

    @staticmethod
    def _extract_version(output: str) -> Optional[str]:
        """Extract a semver-like version string from command output.

        Args:
            output: Raw output from a version command.

        Returns:
            Extracted version string or None.
        """
        match = re.search(r"(\d+\.\d+(?:\.\d+)?)", output)
        return match.group(1) if match else None

    @staticmethod
    def _version_tuple(version: str) -> tuple[int, ...]:
        """Convert a version string to a comparable tuple.

        Args:
            version: Dot-separated version string (e.g. '3.10.2').

        Returns:
            Tuple of integers for comparison.
        """
        return tuple(int(p) for p in version.split("."))

    def check_python_version(self, minimum: str = "3.10") -> bool:
        """Check that the Python interpreter meets the minimum version.

        Args:
            minimum: Minimum required version (e.g. '3.10').

        Returns:
            True if the current Python version is sufficient.
        """
        try:
            result = subprocess.run(
                ["python3", "--version"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            version = self._extract_version(result.stdout)
            if version is None:
                logger.warning("Could not parse Python version from: %s", result.stdout)
                return False
            meets = self._version_tuple(version) >= self._version_tuple(minimum)
            if not meets:
                logger.error(
                    "Python %s found but %s+ is required", version, minimum
                )
            return meets
        except Exception as e:
            logger.error("Failed to check Python version: %s", e)
            return False

    def check_node_version(self, minimum: str = "18.0") -> bool:
        """Check that Node.js meets the minimum version (required for Promptfoo).

        Args:
            minimum: Minimum required version (e.g. '18.0').

        Returns:
            True if the current Node.js version is sufficient.
        """
        try:
            result = subprocess.run(
                ["node", "--version"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            # Node outputs 'v18.17.0' format
            version = self._extract_version(result.stdout)
            if version is None:
                return False
            return self._version_tuple(version) >= self._version_tuple(minimum)
        except Exception:
            return False

    def check_ollama_running(self, host: str = "http://localhost:11434") -> bool:
        """Check that Ollama is actively serving on the expected port.

        Args:
            host: Ollama API base URL.

        Returns:
            True if Ollama responds to health check.
        """
        import httpx

        try:
            response = httpx.get(f"{host}/api/tags", timeout=5.0)
            return response.status_code == 200
        except Exception:
            return False

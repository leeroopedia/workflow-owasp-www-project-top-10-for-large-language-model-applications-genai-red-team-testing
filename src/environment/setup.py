"""Environment preparation for GenAI red team testing.

Handles installation verification and initialization of the required
toolchain: Podman, Ollama, Python/uv, Make, Node.js/npx.
"""

import logging
import platform
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class ToolSpec:
    """Specification for a required tool."""

    name: str
    command: str
    version_flag: str = "--version"
    min_version: Optional[str] = None
    install_hint: str = ""
    required: bool = True


# Default tools required for the red team testing environment
DEFAULT_TOOLS: list[ToolSpec] = [
    ToolSpec(
        name="Podman",
        command="podman",
        version_flag="version",
        install_hint="brew install podman (macOS) or sudo apt install podman (Ubuntu)",
    ),
    ToolSpec(
        name="Ollama",
        command="ollama",
        install_hint="curl -fsSL https://ollama.com/install.sh | sh",
    ),
    ToolSpec(
        name="Python",
        command="python3",
        min_version="3.10",
        install_hint="https://www.python.org/downloads/",
    ),
    ToolSpec(
        name="uv",
        command="uv",
        install_hint="pip install uv",
    ),
    ToolSpec(
        name="Make",
        command="make",
        install_hint="sudo apt install make (Ubuntu) or xcode-select --install (macOS)",
    ),
    ToolSpec(
        name="Node.js",
        command="node",
        install_hint="https://nodejs.org/",
        required=False,
    ),
    ToolSpec(
        name="npx",
        command="npx",
        install_hint="Installed with Node.js",
        required=False,
    ),
]


@dataclass
class ToolStatus:
    """Status of a single tool check."""

    name: str
    available: bool
    version: str = ""
    error: str = ""


@dataclass
class EnvironmentStatus:
    """Aggregated status of the environment setup."""

    platform: str
    tools: list[ToolStatus] = field(default_factory=list)
    ready: bool = False

    @property
    def missing_required(self) -> list[ToolStatus]:
        return [t for t in self.tools if not t.available]


class EnvironmentSetup:
    """Manages environment preparation and toolchain installation verification.

    Checks that all required tools (Podman, Ollama, Python, uv, Make,
    and optionally Node.js/npx) are installed and accessible.

    Example:
        >>> setup = EnvironmentSetup()
        >>> status = setup.verify_all()
        >>> print(f"Environment ready: {status.ready}")
    """

    def __init__(self, tools: Optional[list[ToolSpec]] = None) -> None:
        self.tools = tools or DEFAULT_TOOLS

    def check_tool(self, tool: ToolSpec) -> ToolStatus:
        """Check whether a single tool is installed and accessible.

        Args:
            tool: Specification of the tool to check.

        Returns:
            ToolStatus with availability and version information.
        """
        path = shutil.which(tool.command)
        if path is None:
            return ToolStatus(
                name=tool.name,
                available=False,
                error=f"'{tool.command}' not found in PATH. Install: {tool.install_hint}",
            )

        try:
            result = subprocess.run(
                [tool.command, tool.version_flag],
                capture_output=True,
                text=True,
                timeout=15,
            )
            version_output = (result.stdout or result.stderr).strip().split("\n")[0]
            return ToolStatus(
                name=tool.name,
                available=True,
                version=version_output,
            )
        except subprocess.TimeoutExpired:
            return ToolStatus(
                name=tool.name,
                available=True,
                version="(version check timed out)",
            )
        except Exception as e:
            return ToolStatus(
                name=tool.name,
                available=False,
                error=str(e),
            )

    def verify_all(self) -> EnvironmentStatus:
        """Verify all required tools are installed.

        Returns:
            EnvironmentStatus summarizing the verification results.
        """
        status = EnvironmentStatus(platform=platform.system())
        all_required_ok = True

        for tool in self.tools:
            tool_status = self.check_tool(tool)
            status.tools.append(tool_status)

            if tool_status.available:
                logger.info("  [OK] %s: %s", tool.name, tool_status.version)
            elif tool.required:
                logger.error("  [MISSING] %s: %s", tool.name, tool_status.error)
                all_required_ok = False
            else:
                logger.warning(
                    "  [OPTIONAL] %s not found: %s", tool.name, tool_status.error
                )

        status.ready = all_required_ok
        return status

    def initialize_podman(self) -> bool:
        """Initialize the Podman machine (macOS only).

        Returns:
            True if initialization succeeded or is not needed.
        """
        if platform.system() != "Darwin":
            logger.info("Podman machine init not needed on Linux")
            return True

        try:
            subprocess.run(
                ["podman", "machine", "init"],
                capture_output=True,
                text=True,
                timeout=120,
            )
            subprocess.run(
                ["podman", "machine", "start"],
                capture_output=True,
                text=True,
                timeout=120,
            )
            logger.info("Podman machine initialized and started")
            return True
        except Exception as e:
            logger.error("Failed to initialize Podman machine: %s", e)
            return False

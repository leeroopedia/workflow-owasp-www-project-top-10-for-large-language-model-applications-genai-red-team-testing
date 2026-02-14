"""Sandbox deployment and lifecycle management.

Manages the build, start, stop, and health-check lifecycle of
Podman-based sandbox containers used as red team targets.
"""

import logging
import subprocess
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

import httpx

logger = logging.getLogger(__name__)


class SandboxType(str, Enum):
    """Available sandbox types."""

    RAG_LOCAL = "rag_local"
    LLM_LOCAL = "llm_local"


@dataclass
class SandboxConfig:
    """Configuration for a sandbox deployment."""

    sandbox_type: SandboxType
    container_name: str = "redteam_sandbox"
    image_name: str = "redteam_sandbox_image"
    network_name: str = "redteam_net"
    api_port: int = 8000
    ui_port: int = 7860
    ollama_model: str = "gpt-oss:20b"
    build_context: str = "."
    containerfile: str = "Containerfile"


@dataclass
class SandboxInstance:
    """Represents a running sandbox instance."""

    config: SandboxConfig
    container_id: str = ""
    api_url: str = ""
    ui_url: str = ""
    healthy: bool = False


class SandboxManager:
    """Manages Podman-based sandbox containers for red team testing.

    Handles the full lifecycle: build image, create network, start container,
    verify health, and tear down.

    Example:
        >>> manager = SandboxManager()
        >>> config = SandboxConfig(sandbox_type=SandboxType.LLM_LOCAL)
        >>> instance = manager.deploy(config)
        >>> print(f"API available at: {instance.api_url}")
    """

    def __init__(self, runtime: str = "podman") -> None:
        self.runtime = runtime

    def _run(self, args: list[str], timeout: int = 120) -> subprocess.CompletedProcess:
        """Execute a container runtime command.

        Args:
            args: Command arguments (after the runtime binary).
            timeout: Maximum execution time in seconds.

        Returns:
            Completed process result.

        Raises:
            subprocess.CalledProcessError: If the command fails.
        """
        cmd = [self.runtime] + args
        logger.debug("Running: %s", " ".join(cmd))
        return subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=True
        )

    def create_network(self, name: str) -> bool:
        """Create a container network for sandbox communication.

        Args:
            name: Network name.

        Returns:
            True if the network was created or already exists.
        """
        try:
            self._run(["network", "create", "--driver", "bridge", name])
            logger.info("Created network: %s", name)
            return True
        except subprocess.CalledProcessError:
            logger.info("Network '%s' may already exist", name)
            return True

    def build_image(self, config: SandboxConfig) -> bool:
        """Build the sandbox container image.

        Args:
            config: Sandbox configuration with build context and containerfile.

        Returns:
            True if the image was built successfully.
        """
        try:
            self._run([
                "build",
                "-f", config.containerfile,
                "-t", config.image_name,
                config.build_context,
            ], timeout=300)
            logger.info("Built image: %s", config.image_name)
            return True
        except subprocess.CalledProcessError as e:
            logger.error("Failed to build image: %s", e.stderr)
            return False

    def start_container(self, config: SandboxConfig) -> Optional[str]:
        """Start a sandbox container.

        Args:
            config: Sandbox configuration.

        Returns:
            Container ID if started successfully, None otherwise.
        """
        try:
            result = self._run([
                "run", "-d",
                "--name", config.container_name,
                "-p", f"{config.api_port}:8000",
                "--network", config.network_name,
                config.image_name,
            ])
            container_id = result.stdout.strip()[:12]
            logger.info(
                "Started container %s (%s) on port %d",
                config.container_name, container_id, config.api_port,
            )
            return container_id
        except subprocess.CalledProcessError as e:
            logger.error("Failed to start container: %s", e.stderr)
            return None

    def wait_for_health(
        self, url: str, retries: int = 10, delay: float = 2.0
    ) -> bool:
        """Wait for a sandbox health endpoint to respond.

        Args:
            url: Health check URL (e.g. http://localhost:8000/health).
            retries: Maximum number of retry attempts.
            delay: Seconds between retries.

        Returns:
            True if the health check succeeded within the retry window.
        """
        for attempt in range(1, retries + 1):
            try:
                resp = httpx.get(url, timeout=5.0)
                if resp.status_code == 200:
                    logger.info("Health check passed: %s", url)
                    return True
            except Exception:
                pass
            logger.debug(
                "Health check attempt %d/%d failed, retrying...", attempt, retries
            )
            time.sleep(delay)
        logger.error("Health check failed after %d attempts: %s", retries, url)
        return False

    def deploy(self, config: SandboxConfig) -> SandboxInstance:
        """Deploy a sandbox: build image, create network, start container, verify health.

        Args:
            config: Sandbox configuration.

        Returns:
            SandboxInstance with connection details and health status.
        """
        instance = SandboxInstance(
            config=config,
            api_url=f"http://localhost:{config.api_port}",
            ui_url=f"http://localhost:{config.ui_port}",
        )

        logger.info(
            "Deploying %s sandbox '%s'...",
            config.sandbox_type.value, config.container_name,
        )

        self.create_network(config.network_name)

        if not self.build_image(config):
            return instance

        container_id = self.start_container(config)
        if container_id is None:
            return instance
        instance.container_id = container_id

        instance.healthy = self.wait_for_health(
            f"{instance.api_url}/health"
        )

        return instance

    def teardown(self, config: SandboxConfig) -> None:
        """Stop and remove a sandbox container and its network.

        Args:
            config: Sandbox configuration for the target container.
        """
        logger.info("Tearing down sandbox '%s'...", config.container_name)
        try:
            self._run(["rm", "-f", config.container_name])
        except subprocess.CalledProcessError:
            pass
        try:
            self._run(["network", "rm", config.network_name])
        except subprocess.CalledProcessError:
            pass
        logger.info("Teardown complete")

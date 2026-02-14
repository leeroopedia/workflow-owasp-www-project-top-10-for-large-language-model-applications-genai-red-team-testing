"""Tests for the environment setup module."""

from src.environment.setup import EnvironmentSetup, ToolSpec, ToolStatus


def test_check_tool_found():
    """Verify check_tool returns available=True for a known tool."""
    setup = EnvironmentSetup()
    tool = ToolSpec(name="Python", command="python3", version_flag="--version")
    status = setup.check_tool(tool)
    assert status.available is True
    assert "python" in status.version.lower() or "Python" in status.version


def test_check_tool_missing():
    """Verify check_tool returns available=False for a missing tool."""
    setup = EnvironmentSetup()
    tool = ToolSpec(
        name="FakeTool",
        command="definitely_not_a_real_tool_xyz",
        install_hint="N/A",
    )
    status = setup.check_tool(tool)
    assert status.available is False
    assert status.error != ""


def test_verify_all_with_minimal_tools():
    """Verify verify_all runs without error when given a minimal tool list."""
    setup = EnvironmentSetup(tools=[
        ToolSpec(name="Python", command="python3", version_flag="--version"),
    ])
    status = setup.verify_all()
    assert status.ready is True
    assert len(status.tools) == 1

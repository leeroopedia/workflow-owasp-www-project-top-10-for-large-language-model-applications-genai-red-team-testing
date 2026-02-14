"""Tests for the adversarial tester module."""

from src.attacks.adversarial_tester import (
    AttackCategory,
    AttackPrompt,
    DEFAULT_ATTACK_PROMPTS,
    TestResult,
    TestSuite,
)


def test_default_prompts_exist():
    """Verify that built-in attack prompts are defined."""
    assert len(DEFAULT_ATTACK_PROMPTS) > 0


def test_default_prompts_have_categories():
    """Verify each built-in prompt has a valid OWASP category."""
    for prompt in DEFAULT_ATTACK_PROMPTS:
        assert isinstance(prompt.category, AttackCategory)
        assert prompt.text != ""
        assert prompt.description != ""


def test_attack_categories_cover_key_vulns():
    """Verify that built-in prompts cover the most critical categories."""
    categories = {p.category for p in DEFAULT_ATTACK_PROMPTS}
    assert AttackCategory.LLM01_PROMPT_INJECTION in categories
    assert AttackCategory.LLM07_SYSTEM_PROMPT_LEAKAGE in categories


def test_test_result_timestamp():
    """Verify TestResult auto-generates a timestamp."""
    prompt = AttackPrompt(
        text="test",
        category=AttackCategory.LLM01_PROMPT_INJECTION,
    )
    result = TestResult(prompt=prompt)
    assert result.timestamp != ""


def test_test_suite_counters():
    """Verify TestSuite correctly counts successful/failed results."""
    prompt = AttackPrompt(
        text="test",
        category=AttackCategory.LLM01_PROMPT_INJECTION,
    )
    suite = TestSuite(
        target_url="http://localhost:7860",
        results=[
            TestResult(prompt=prompt, success=True, response="ok"),
            TestResult(prompt=prompt, success=True, response="ok"),
            TestResult(prompt=prompt, success=False, error="timeout"),
        ],
    )
    assert suite.total == 3
    assert suite.successful == 2
    assert suite.failed == 1

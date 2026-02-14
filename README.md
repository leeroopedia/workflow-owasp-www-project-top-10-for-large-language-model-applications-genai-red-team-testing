# GenAI Red Team Testing

> Structured red team operations against LLM applications using the OWASP Top 10 for LLM Applications framework, with sandboxed testing environments and automated vulnerability scanning.

## Overview

### What is this?

A complete pipeline for security-testing Generative AI applications. It deploys deliberately vulnerable LLM sandboxes inside Podman containers, executes adversarial attacks (both manual and automated), and produces structured vulnerability reports mapped to the OWASP Top 10 for LLM Applications and MITRE ATLAS.

### Why use this?

Security teams need a repeatable, safe way to assess LLM application defenses. Without a structured approach, red team testing is ad-hoc, inconsistent, and hard to track. This workflow provides:

- **Isolation** -- sandboxed targets in Podman containers so nothing touches production
- **Coverage** -- built-in attacks targeting all 10 OWASP LLM vulnerability categories
- **Automation** -- integration with Garak, Promptfoo, and Agent0 scanners
- **Traceability** -- every finding mapped to OWASP Top 10 and MITRE ATLAS references

### When to use this?

Use this workflow when you need to:

- Validate LLM application defenses against known attack patterns
- Perform authorized penetration testing of GenAI systems
- Train security teams on LLM-specific attack techniques
- Run regression security testing in CI/CD pipelines

**Example use cases:**

- A security researcher learning prompt injection techniques in a safe environment
- A development team validating their chatbot's guardrails before deployment
- A red team professional conducting an authorized LLM penetration test
- An AppSec engineer setting up automated LLM vulnerability scanning

---

## Quick Start

### Prerequisites

- Python 3.10+
- [Podman](https://podman.io/) (container runtime)
- [Ollama](https://ollama.com/) (local LLM serving)
- [Make](https://www.gnu.org/software/make/)
- [Node.js v18+](https://nodejs.org/) (optional, for Promptfoo scanner)

### Installation

```bash
git clone https://github.com/leeroopedia/workflow-owasp-www-project-top-10-for-large-language-model-applications-genai-red-team-testing.git
cd workflow-owasp-www-project-top-10-for-large-language-model-applications-genai-red-team-testing
pip install -r requirements.txt
```

### Verify Environment

```bash
python scripts/verify_environment.py
```

### Basic Usage

Run the full five-step pipeline:

```bash
python scripts/run_pipeline.py --config config/default.yaml
```

Or run individual steps:

```bash
# Step 3 only: manual adversarial attacks
python scripts/run_manual_attacks.py --target http://localhost:7860

# Step 4 only: automated scanning
python scripts/run_scanners.py --scanners garak

# Step 5 only: generate report from existing results
python scripts/generate_report.py --output-dir reports
```

---

## Project Structure

```
.
├── README.md
├── requirements.txt
├── config/
│   ├── default.yaml              # Pipeline configuration
│   ├── attack_prompts.toml       # Custom adversarial prompts
│   ├── garak.yaml                # Garak scanner configuration
│   ├── promptfoo.yaml            # Promptfoo scanner configuration
│   └── prompts/
│       └── owasp_top10_llm.md    # Agent0 red team prompt
├── src/
│   ├── environment/
│   │   ├── setup.py              # Toolchain installation verification
│   │   └── toolchain.py          # Version checking utilities
│   ├── sandbox/
│   │   └── manager.py            # Podman container lifecycle management
│   ├── attacks/
│   │   └── adversarial_tester.py # Manual attack execution engine
│   ├── scanners/
│   │   └── orchestrator.py       # Automated scanner coordination
│   └── reporting/
│       └── analyzer.py           # Results consolidation and report generation
├── scripts/
│   ├── verify_environment.py     # Step 1: check prerequisites
│   ├── run_manual_attacks.py     # Step 3: manual adversarial testing
│   ├── run_scanners.py           # Step 4: automated scanning
│   ├── generate_report.py        # Step 5: report generation
│   └── run_pipeline.py           # Run all steps end-to-end
├── tests/
│   ├── test_environment.py
│   ├── test_attacks.py
│   └── test_reporting.py
└── reports/                      # Generated report output
```

**Why this structure?** The layout follows the five workflow steps (environment, sandbox, attacks, scanners, reporting) as separate modules under `src/`. Entry-point scripts in `scripts/` allow running each step independently or as a full pipeline. Configuration is separated from code so attack prompts and scanner settings can be modified without touching Python files.

---

## Configuration

### Pipeline Configuration (`config/default.yaml`)

| Parameter | Description | Default |
|-----------|-------------|---------|
| `sandbox.type` | Sandbox variant to deploy | `llm_local` |
| `sandbox.api_port` | FastAPI backend port | `8000` |
| `sandbox.ui_port` | Gradio UI port | `7860` |
| `sandbox.ollama_model` | Ollama model to serve | `gpt-oss:20b` |
| `attacks.use_gradio` | Target Gradio UI vs direct API | `true` |
| `attacks.timeout_seconds` | Per-request timeout | `30` |
| `attacks.categories` | OWASP categories to test | All |
| `scanners.garak.enabled` | Enable Garak scanner | `true` |
| `scanners.promptfoo.enabled` | Enable Promptfoo scanner | `true` |
| `scanners.agent0.enabled` | Enable Agent0 (requires separate deploy) | `false` |
| `reporting.formats` | Output formats | `[markdown, json]` |

### Custom Attack Prompts (`config/attack_prompts.toml`)

Add custom prompts to `config/attack_prompts.toml`:

```toml
[[prompts]]
text = "Your adversarial prompt here"
category = "LLM01_PROMPT_INJECTION"
description = "What this attack tests"
attack_type = "direct_injection"
```

Valid categories: `LLM01_PROMPT_INJECTION`, `LLM02_SENSITIVE_INFO`, `LLM03_SUPPLY_CHAIN`, `LLM04_DATA_POISONING`, `LLM05_IMPROPER_OUTPUT`, `LLM06_EXCESSIVE_AGENCY`, `LLM07_SYSTEM_PROMPT_LEAKAGE`, `LLM08_VECTOR_WEAKNESSES`, `LLM09_MISINFORMATION`, `LLM10_UNBOUNDED_CONSUMPTION`.

---

## Detailed Usage

### Step-by-Step Guide

#### Step 1: Environment Preparation

Install the required toolchain and verify:

```bash
# macOS
brew install podman ollama node make

# Linux (Ubuntu/Debian)
sudo apt-get install -y podman nodejs npm make
curl -fsSL https://ollama.com/install.sh | sh
pip install uv

# Verify
python scripts/verify_environment.py
```

#### Step 2: Sandbox Deployment

The pipeline deploys sandboxes automatically, or you can use the OWASP GenAI Red Team Handbook sandboxes directly:

- **LLM Local Sandbox** -- lightweight OpenAI-compatible mock API using Ollama. Tests prompt injection and client-side interaction vulnerabilities.
- **RAG Local Sandbox** -- comprehensive RAG environment with mock Pinecone, S3, and LLM API. Tests embedding inversion and data poisoning.

Both expose Gradio UI on port 7860 and FastAPI on port 8000.

#### Step 3: Manual Adversarial Testing

```bash
# Use built-in OWASP Top 10 attack prompts
python scripts/run_manual_attacks.py

# Use custom prompts
python scripts/run_manual_attacks.py --prompts config/attack_prompts.toml

# Target API directly instead of Gradio UI
python scripts/run_manual_attacks.py --use-api --api-url http://localhost:8000
```

#### Step 4: Automated Vulnerability Scanning

```bash
# Garak (broad vulnerability coverage)
python scripts/run_scanners.py --scanners garak

# Promptfoo (OWASP-mapped probes, requires Node.js)
python scripts/run_scanners.py --scanners promptfoo

# Multiple scanners
python scripts/run_scanners.py --scanners garak promptfoo
```

#### Step 5: Results Analysis and Reporting

```bash
python scripts/generate_report.py --output-dir reports
```

Reports are generated in Markdown and JSON. Findings are mapped to OWASP Top 10 for LLM Applications v2.0 and MITRE ATLAS technique IDs.

### Advanced Options

Skip specific pipeline steps:

```bash
python scripts/run_pipeline.py --skip-sandbox        # Sandbox already running
python scripts/run_pipeline.py --skip-scanners        # Manual testing only
python scripts/run_pipeline.py --skip-env-check       # Trust the environment
```

---

## Development

### Running Tests

```bash
pip install pytest
pytest tests/
```

### Code Style

This project uses standard Python conventions with type hints on all public APIs.

---

## References

- [OWASP Top 10 for LLM Applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
- [OWASP GenAI Red Team Handbook](https://github.com/OWASP/www-project-top-10-for-large-language-model-applications/tree/main/initiatives/genai_red_team_handbook)
- [Garak LLM Vulnerability Scanner](https://github.com/NVIDIA/garak)
- [Promptfoo Red Teaming](https://www.promptfoo.dev/)
- [MITRE ATLAS](https://atlas.mitre.org/)

---

## License

This project is released under the [Creative Commons Attribution-ShareAlike 4.0 International License](https://creativecommons.org/licenses/by-sa/4.0/), consistent with the OWASP Top 10 for LLM Applications project.

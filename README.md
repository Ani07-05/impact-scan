# Impact Scan

![Python CI](https://github.com/Ani07-05/impact-scan/actions/workflows/ci.yml/badge.svg)
![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Python Version](https://img.shields.io/badge/python-3.9%2B-blue)

**Impact Scan** is an advanced, AI-powered security vulnerability scanner for codebases. It goes beyond traditional static analysis by leveraging Large Language Models (LLMs) to understand context, reduce false positives, and suggest intelligent fixes.

## Features

- **AI-Powered Analysis**: Uses models like GPT-4, Claude, or Gemini to validate findings and explain vulnerabilities.
- **Groq-Powered Repository Analysis**: Automatically analyzes your codebase and generates custom security rules tailored to your specific architecture.
- **Agentic Architecture**:
    - **StaticAnalysisAgent**: Deep code scanning using Semgrep and Bandit.
    - **ComprehensiveSecurityCrawler**: Web-enriched thread intelligence and exploit verification.
    - **ModernWebIntelligenceAgent**: Real-time vulnerability research.
- **Intelligent Fixes**: Auto-generates code patches for discovered issues.
- **Knowledge Graph**: visualizations of your project's security posture.
- **CI/CD Ready**: Easy integration with GitHub Actions and other pipelines.

## Installation

```bash
pip install impact-scan
# OR using poetry
poetry add impact-scan
```

## Usage

### Initialize Repository Analysis (Recommended First Step)
Generate custom security rules for your codebase using Groq AI:
```bash
# Requires GROQ_API_KEY environment variable
impact-scan init-repo .

# This generates:
# - impact-scan.md (detailed analysis)
# - .impact-scan/custom-rules.yml (tailored security rules)
```

See [GROQ_REPO_ANALYSIS.md](GROQ_REPO_ANALYSIS.md) for detailed instructions.

### Basic Scan
Scan the current directory:
```bash
impact-scan scan .
```

### Scan with AI Enrichment
Enable AI features for better accuracy:
```bash
impact-scan scan . --ai openai
```

### Fix Vulnerabilities
Interactively apply fixes:
```bash
impact-scan scan . --fix
```

### CI/CD Mode
Run in automated environments:
```bash
impact-scan scan . --fix-auto --yes --min-severity high
```

## Change-risk ranking (ML)

Rank commits by calibrated probability of introducing a vulnerability, with abstention and influential hunks:

```bash
pip install 'impact-scan[ml]'
impact-scan risk score origin/main..HEAD
```

Training, evaluation protocol and limitations: [docs/RISK.md](docs/RISK.md).

## Configuration

Create a `.impact-scan.yml` file in your root directory:

```yaml
profile: balanced
min_severity: medium
enable_web_search: true
ai_provider: openai
ignore_paths:
  - tests/
  - node_modules/
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.


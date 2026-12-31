# mcp-audit

Security auditor for AI/MCP configuration files. Recursively scans directories
for `.json` and `.yaml` MCP configs, redacts hardcoded secrets, flags risky shell
executions, analyzes blast radius with an LLM, and emits a recruiter-ready
Markdown security report.

[![Python](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/)
[![typer](https://img.shields.io/badge/CLI-typer-green.svg)](https://typer.tiangolo.com/)
[![rich](https://img.shields.io/badge/terminal-rich-purple.svg)](https://github.com/Textualize/rich)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Security Audit](https://img.shields.io/badge/threat-model-prompt--injection-red.svg)](#security--threat-model)

## Features

- **Discovery** — recursively finds `.json` / `.yaml` / `.yml` MCP config files.
- **Sanitization** — redacts hardcoded API keys, tokens, and secrets with `[REDACTED]`.
- **Risk detection** — flags risky shell executions (`bash`, `sh`, `curl`, `rm`, `powershell`, …) in `command` and `args`.
- **Blast-radius analysis** — LLM-powered (Gemini 2.5 Flash or OpenRouter) plain-English prompt-injection impact, severity rating, and a hardened config snippet. Offline heuristic fallback when no API key is configured.
- **Hardened output** (`--fix`) — writes `*.hardened.json` files with safe, production-ready config.
- **Reporting** — Markdown `audit_report.md` plus a color-coded Rich summary table in the terminal.

## Installation

```bash
git clone https://github.com/your-org/mcp-audit.git
cd mcp-audit
pip install -r requirements.txt
```

## Usage

Scan the current directory:

```bash
python main.py scan
```

Scan a specific path and write a custom report:

```bash
python main.py scan ./mcp-configs -o audit_report.md
```

Scan and save hardened config files next to each original:

```bash
python main.py scan ./mcp-configs --fix
```

## Architecture

```mermaid
flowchart TD
    A[User runs `mcp-audit scan`] --> B[CLI: main.py]
    B --> C[Scanner: scanner.py]
    C --> D[Find .json/.yaml MCP configs]
    D --> E[Sanitize secrets → [REDACTED]]
    E --> F[Flag risky shell commands]
    F --> G[Analyzer: analyzer.py]
    G --> H{API key set?}
    H -- Yes --> I[LLM: Gemini 2.5 Flash / OpenRouter]
    H -- No --> J[Offline heuristic analysis]
    I --> K[Blast radius + severity + hardened config]
    J --> K
    K --> L[Reporter: reporter.py]
    L --> M[audit_report.md]
    L --> N[Rich color-coded summary table]
    B -- --fix --> O[Write *.hardened.json files]
```

## Sample CLI output

```
$ python main.py scan ./test_samples --fix

┌──────────────────────────────────────────────────────────────────────┐
│                   mcp-audit Security Summary                         │
├─────────────────┬──────────┬─────────┬──────────────────────────────┤
│ File            │ Severity │ Risks   │ Blast Radius                 │
├─────────────────┼──────────┼─────────┼──────────────────────────────┤
│ test_samples/...│ critical │ 4       │ An attacker who can inject ...│
└─────────────────┴──────────┴─────────┴──────────────────────────────┘

Hardened config written to test_samples/vulnerable_mcp.json.hardened.json
[bold green]Report written to audit_report.md[/bold green]
```

## Web UI Usage

Launch the Streamlit dashboard:

```bash
streamlit run app.py
```

The dashboard provides:
- **Offline mode** by default; optionally enter a `GEMINI_API_KEY` in the sidebar for LLM-powered blast-radius analysis.
- A **sample vulnerable config** button to test without uploading a file.
- Two input tabs: paste raw MCP JSON/YAML, or upload a `.json` / `.yaml` / `.yml` file.
- A **Run Security Audit** button that shows color-coded severity metrics, flagged risky commands/secrets (with `[REDACTED]` values), the plain-English Blast Radius explanation, and a side-by-side Original vs. Hardened config comparison with a download button for the hardened config.

## Example hardened output (`*.hardened.json`)

```json
{
  "mcpServers": {
    "example-server": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/safe/dir"],
      "env": {
        "OPENAI_API_KEY": "[REDACTED - load from secure env var]",
        "GITHUB_TOKEN": "[REDACTED - load from secure env var]"
      }
    }
  }
}
```

## Security & Threat Model

### Threat: Prompt Injection via MCP Config

MCP (Model Context Protocol) servers are configured with a `command`, `args`, and `env`. An attacker who can influence model input (prompt injection) can cause an MCP client to invoke these commands with attacker-controlled arguments. A config that runs `bash -c <user input>` or exfiltrates data via `curl` turns the MCP client into a remote code execution and data-exfiltration primitive. Hardcoded API keys and tokens in the config compound the risk: they can be leaked through logged output, error messages, or injected prompts, granting attackers access to external services.

### How mcp-audit prevents prompt injection

1. **Secrets are treated as data, never executed.** `scanner.py` detects hardcoded API keys, tokens, and passwords using regex (e.g. `sk-…`, `ghp_…`, `AKIA…`, `key=value` forms) and replaces the values with `[REDACTED]` before any analysis or reporting. Secrets never reach the LLM prompt in plaintext.

2. **Untrusted config strings are data, not code.** Every string value from the scanned config is handled as opaque data. The analyzer builds a structured JSON payload from redacted configs and risks; it does not `eval`, `exec`, or shell-join config contents. The LLM is asked to reason about the config and emit a hardened snippet — it never receives raw executable shell strings to run.

3. **Risky shell execution is flagged and neutralized.** Commands such as `bash`, `sh`, `curl`, `rm`, and `powershell` in `command` or `args` are detected as `risky_shell_execution` findings. The hardened config replaces shell-based commands with safe, sandboxed alternatives (e.g. `npx @modelcontextprotocol/server-filesystem`) and scrubs secret environment variables.

4. **Blast-radius analysis assumes hostile model input.** The LLM/heuristic analysis explicitly assumes an attacker controls model input and explains how the granted permissions could be abused, producing a severity rating and a hardened config that removes the risky behavior while preserving intended functionality.

5. **Defense in depth.** Reporters never log raw secrets. Hardened files are written with a `.hardened.json` suffix so originals remain untouched until an operator reviews and promotes them. The `--fix` flag is opt-in; no config is modified automatically without explicit user intent.

## Requirements

- Python 3.10+
- `typer`, `rich`, `requests`, `pyyaml`, `streamlit`

Set `GEMINI_API_KEY` or `OPENROUTER_API_KEY` in the environment for LLM-powered analysis. Without a key, mcp-audit falls back to a deterministic offline heuristic analysis.

## License

MIT

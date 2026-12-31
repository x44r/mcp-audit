"""CLI entry point for mcp-audit.

Discovers AI/MCP configuration files, sanitizes them, analyzes them with an
LLM API, writes a Markdown security report, and optionally saves hardened
config files.
"""

from __future__ import annotations

from pathlib import Path

import typer

from analyzer import analyze_configs
from reporter import write_report
from scanner import find_configs, sanitize_configs

app = typer.Typer(
    help="mcp-audit: security auditor for AI/MCP configuration files."
)


@app.command()
def scan(
    path: str = typer.Argument(".", help="Directory to scan for AI/MCP configs."),
    output: str = typer.Option(
        "audit_report.md", "-o", "--output", help="Markdown report output path."
    ),
    fix: bool = typer.Option(
        False, "--fix", help="Save hardened *.hardened.json config files."
    ),
) -> None:
    """Scan a directory, sanitize configs, analyze, and write a report."""
    raw_configs = find_configs(path)
    sanitized_configs = sanitize_configs(raw_configs)
    findings = analyze_configs(sanitized_configs)
    write_report(findings, output)

    if fix:
        for finding in findings:
            source_path = Path(finding.get("path", ""))
            hardened = finding.get("analysis", {}).get("hardened_config", "")
            if not hardened:
                continue
            target = source_path.with_name(source_path.name + ".hardened.json")
            try:
                target.write_text(hardened, encoding="utf-8")
                typer.echo(f"Hardened config written to {target}")
            except OSError as exc:
                typer.echo(f"Failed to write {target}: {exc}", err=True)


if __name__ == "__main__":
    app()

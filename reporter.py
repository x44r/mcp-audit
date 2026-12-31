"""Saves security analysis findings as a Markdown report.

Writes ``audit_report.md`` and prints a color-coded summary table to the
terminal using Rich.
"""

from __future__ import annotations

from rich.console import Console
from rich.table import Table

_SEVERITY_STYLE = {
    "critical": "bold white on red",
    "high": "bold red",
    "medium": "bold yellow",
    "low": "bold green",
    "unknown": "dim",
}


def _summary_table(findings: list[dict]) -> Table:
    table = Table(title="mcp-audit Security Summary", header_style="bold magenta")
    table.add_column("File", style="cyan", no_wrap=True)
    table.add_column("Severity", justify="center")
    table.add_column("Risks", justify="center")
    table.add_column("Blast Radius", style="white")

    for finding in findings:
        severity = finding.get("analysis", {}).get("severity", "unknown")
        style = _SEVERITY_STYLE.get(severity, "dim")
        blast = finding.get("analysis", {}).get("blast_radius", "")
        short_blast = (blast[:80] + "…") if len(blast) > 80 else blast
        table.add_row(
            finding.get("path", ""),
            f"[{style}]{severity}[/{style}]",
            str(len(finding.get("risks", []))),
            short_blast,
        )
    return table


def write_report(findings: list[dict], output: str) -> None:
    """Write analysis findings to a Markdown report file and print a summary."""
    lines: list[str] = []
    lines.append("# mcp-audit Security Report")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append(f"- Files scanned: {len(findings)}")
    total_risks = sum(len(f.get("risks", [])) for f in findings)
    lines.append(f"- Total risks found: {total_risks}")
    lines.append("")

    for finding in findings:
        path = finding.get("path", "")
        analysis = finding.get("analysis", {})
        severity = analysis.get("severity", "unknown")
        risks = finding.get("risks", [])
        blast_radius = analysis.get("blast_radius", "")
        hardened = analysis.get("hardened_config", "")

        lines.append(f"## {path}")
        lines.append("")
        lines.append(f"**Severity:** {severity}")
        lines.append("")
        lines.append("### Risks")
        lines.append("")
        if risks:
            for risk in risks:
                lines.append(f"- **{risk.get('type', 'risk')}** — {risk.get('location', '')}")
                if risk.get("key"):
                    lines.append(f"  - Key: {risk['key']}")
        else:
            lines.append("- None")
        lines.append("")
        lines.append("### Blast Radius")
        lines.append("")
        lines.append(blast_radius)
        lines.append("")
        lines.append("### Hardened Configuration")
        lines.append("")
        lines.append("```json")
        lines.append(hardened if hardened else "{ }")
        lines.append("```")
        lines.append("")

    with open(output, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))

    console = Console()
    console.print(_summary_table(findings))
    console.print(f"\n[bold green]Report written to {output}[/bold green]")

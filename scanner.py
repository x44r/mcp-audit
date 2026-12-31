"""Finds and sanitizes AI/MCP configuration files."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml

RISKY_COMMANDS = {
    "bash",
    "sh",
    "zsh",
    "powershell",
    "pwsh",
    "cmd",
    "curl",
    "wget",
    "rm",
}

SECRET_PATTERNS = [
    re.compile(
        r"(?i)\b(api[_-]?key|secret|token|password|passwd)\b\s*[:=]\s*[\"']?([^\"'\s,}]+)"
    ),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{36,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
]


def find_configs(path: str) -> list[Path]:
    """Recursively discover .json and .yaml/.yml config files under *path*."""
    root = Path(path)
    if not root.exists():
        return []
    patterns = ("*.json", "*.yaml", "*.yml")
    found: list[Path] = []
    for pattern in patterns:
        found.extend(root.rglob(pattern))
    return sorted(found)


def redact_secrets(text: str) -> tuple[str, bool]:
    """Replace secret-like values in *text* with ``[REDACTED]``.

    Returns the redacted text and whether any change was made.
    """
    changed = False
    result = text

    def repl(match: re.Match[str]) -> str:
        nonlocal changed
        changed = True
        groups = match.groups()
        if groups:
            return f"{groups[0]} = [REDACTED]"
        return "[REDACTED]"

    for pattern in SECRET_PATTERNS:
        result, _ = pattern.subn(repl, result)
    return result, changed


def _walk_redact(node: Any, location: str, risks: list[dict[str, Any]]) -> Any:
    """Recursively redact secret strings, recording each finding in *risks*."""
    if isinstance(node, dict):
        return {
            key: _walk_redact(value, f"{location}.{key}" if location else key, risks)
            for key, value in node.items()
        }
    if isinstance(node, list):
        return [
            _walk_redact(value, f"{location}[{index}]", risks)
            for index, value in enumerate(node)
        ]
    if isinstance(node, str):
        redacted, changed = redact_secrets(node)
        if changed:
            risks.append(
                {
                    "type": "hardcoded_secret",
                    "location": location,
                    "value": "[REDACTED]",
                }
            )
        return redacted
    return node


def _command_base(command: str) -> str:
    """Return the basename of a command without a trailing ``.exe``."""
    name = Path(command).name.lower()
    if name.endswith(".exe"):
        name = name[: -len(".exe")]
    return name


def _is_risky(command: str) -> bool:
    first = command.strip().split()[0] if command.strip() else ""
    return _command_base(first) in RISKY_COMMANDS


def _check_mcp_risks(config: dict[str, Any], base_location: str, risks: list[dict[str, Any]]) -> None:
    """Flag risky shell executions inside MCP server definitions."""
    servers = config.get("mcpServers")
    if not isinstance(servers, dict):
        return

    for server_name, server_cfg in servers.items():
        if not isinstance(server_cfg, dict):
            continue
        prefix = f"{base_location}.mcpServers.{server_name}"

        command = server_cfg.get("command")
        if isinstance(command, str) and _is_risky(command):
            risks.append(
                {
                    "type": "risky_shell_execution",
                    "key": "command",
                    "location": f"{prefix}.command",
                    "value": "[REDACTED]",
                }
            )

        args = server_cfg.get("args")
        if isinstance(args, list):
            for index, arg in enumerate(args):
                if isinstance(arg, str) and _is_risky(arg):
                    risks.append(
                        {
                            "type": "risky_shell_execution",
                            "key": "args",
                            "location": f"{prefix}.args[{index}]",
                            "value": "[REDACTED]",
                        }
                    )


def sanitize_configs(configs: list[Path]) -> list[dict[str, Any]]:
    """Parse, sanitize, and risk-assess each config file.

    Returns a list of dicts with the keys ``path``, ``config`` (sanitized), and
    ``risks`` (a list of risk findings).
    """
    results: list[dict[str, Any]] = []

    for config_path in configs:
        location = str(config_path)
        try:
            with open(config_path, "r", encoding="utf-8") as handle:
                suffix = config_path.suffix.lower()
                if suffix in {".yaml", ".yml"}:
                    raw: Any = yaml.safe_load(handle)
                else:
                    raw = json.load(handle)
        except (OSError, json.JSONDecodeError, yaml.YAMLError):
            continue

        if not isinstance(raw, dict):
            continue

        risks: list[dict[str, Any]] = []
        sanitized = _walk_redact(raw, location, risks)
        _check_mcp_risks(sanitized, location, risks)

        results.append(
            {
                "path": location,
                "config": sanitized,
                "risks": risks,
            }
        )

    return results

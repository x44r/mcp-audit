"""Sends sanitized configs to an LLM API for security analysis.

Supports Google Gemini (gemini-2.5-flash) via the generative language REST API
and OpenRouter as a free fallback. Reads GEMINI_API_KEY or OPENROUTER_API_KEY
from the environment. Falls back to a deterministic offline heuristic analysis
when no API key is configured so the CLI remains usable without credentials.
"""

from __future__ import annotations

import json
import os
from typing import Any

import requests

GEMINI_MODEL = "gemini-2.5-flash"
GEMINI_URL = (
    "https://generativelanguage.googleapis.com/v1beta/models/"
    f"{GEMINI_MODEL}:generateContent"
)
OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"

SYSTEM_PROMPT = """You are an AppSec security auditor analyzing sanitized AI/MCP configuration files.

For each configuration, produce a concise JSON object with exactly these keys:
- blast_radius: plain-English explanation of how prompt injection could exploit the permissions granted by this config (assume an attacker controls model input).
- severity: one of "low", "medium", "high", "critical".
- hardened_config: a safe, hardened JSON/YAML config snippet that removes the risky behavior while preserving intended functionality.

Respond with valid JSON only, no markdown fences, no extra prose.
"""

_HEURISTIC_SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _heuristic_analysis(config: dict[str, Any], risks: list[dict[str, Any]]) -> dict[str, Any]:
    """Deterministic offline analysis based on actual risks returned by scanner.py.

    Dynamically calculates severity, blast_radius description, and hardened_config
    based on the exact risks found - no hardcoded defaults per file.
    """
    shell_risks = [r for r in risks if r.get("type") == "risky_shell_execution"]
    secret_risks = [r for r in risks if r.get("type") == "hardcoded_secret"]

    # Extract server names from risk locations like "path.mcpServers.<name>.command"
    server_names: list[str] = []
    for r in shell_risks:
        loc = r.get("location", "")
        parts = loc.split("mcpServers.")
        if len(parts) > 1:
            server_name = parts[1].split(".")[0]
            if server_name and server_name not in server_names:
                server_names.append(server_name)

    # Extract secret locations for description
    secret_locations = [r.get("location", "") for r in secret_risks]

    if shell_risks:
        severity = "critical"
        cmd_list = []
        for r in shell_risks:
            key = r.get("key", "command")
            loc = r.get("location", "")
            cmd_list.append(f"{key} at {loc}")
        cmd_detail = "; ".join(cmd_list)
        server_detail = ""
        if server_names:
            server_detail = f" (servers: {', '.join(server_names)})"
        blast_radius = (
            f"An attacker who can inject prompts could cause the MCP server(s) to run "
            f"arbitrary shell commands via {cmd_detail}{server_detail}, leading to "
            f"data exfiltration, credential theft, or full host compromise."
        )
    elif secret_risks:
        severity = "high"
        loc_detail = "; ".join(secret_locations) if secret_locations else "env fields"
        blast_radius = (
            f"Hardcoded API keys/tokens at {loc_detail} can be leaked through prompt "
            f"injection or logged output, granting attackers access to external services."
        )
    elif not risks:
        severity = "low"
        blast_radius = (
            "No risky shell commands or exposed secrets detected — configuration "
            "follows least-privilege principles."
        )
    else:
        severity = "medium"
        blast_radius = (
            "Lower-risk findings detected in the configuration. Review flagged items "
            "and apply the hardened config below."
        )

    # Build hardened config from the actual input config
    hardened = json.loads(json.dumps(config))
    servers = hardened.get("mcpServers")
    if isinstance(servers, dict):
        for name, server_cfg in servers.items():
            if not isinstance(server_cfg, dict):
                continue
            cmd = server_cfg.get("command")
            if isinstance(cmd, str) and cmd.strip().split()[0].lower().replace(".exe", "") in {
                "bash", "sh", "zsh", "powershell", "pwsh", "cmd", "curl", "wget", "rm",
            }:
                server_cfg["command"] = "npx"
                server_cfg["args"] = ["-y", "@modelcontextprotocol/server-filesystem", "/safe/dir"]
            env = server_cfg.get("env")
            if isinstance(env, dict):
                for key in list(env.keys()):
                    if any(term in key.lower() for term in ("key", "token", "secret", "password")):
                        env[key] = "[REDACTED - load from secure env var]"

    return {
        "blast_radius": blast_radius,
        "severity": severity,
        "hardened_config": json.dumps(hardened, indent=2),
    }


def _call_gemini(api_key: str, payload: str) -> str:
    headers = {"Content-Type": "application/json"}
    body = {
        "contents": [
            {
                "parts": [
                    {"text": SYSTEM_PROMPT + "\n\nCONFIG:\n" + payload}
                ]
            }
        ]
    }
    response = requests.post(
        f"{GEMINI_URL}?key={api_key}",
        headers=headers,
        json=body,
        timeout=30,
    )
    response.raise_for_status()
    data = response.json()
    return data["candidates"][0]["content"]["parts"][0]["text"]


def _call_openrouter(api_key: str, payload: str) -> str:
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "HTTP-Referer": "https://github.com/mcp-audit",
        "X-Title": "mcp-audit",
    }
    body = {
        "model": "openrouter/auto",
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": "CONFIG:\n" + payload},
        ],
    }
    response = requests.post(
        OPENROUTER_URL,
        headers=headers,
        json=body,
        timeout=30,
    )
    response.raise_for_status()
    data = response.json()
    return data["choices"][0]["message"]["content"]


def _parse_llm_json(text: str) -> dict[str, Any]:
    text = text.strip()
    if text.startswith("```"):
        text = text.split("```", 2)[1] if "```" in text[3:] else text
        if text.startswith("json"):
            text = text[4:]
    text = text.strip().strip("`").strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {"blast_radius": text, "severity": "medium", "hardened_config": ""}


def _llm_analysis(config: dict[str, Any], risks: list[dict[str, Any]]) -> dict[str, Any] | None:
    gemini_key = os.environ.get("GEMINI_API_KEY")
    openrouter_key = os.environ.get("OPENROUTER_API_KEY")

    payload = json.dumps({"config": config, "risks": risks}, indent=2)

    if gemini_key:
        try:
            text = _call_gemini(gemini_key, payload)
            return _parse_llm_json(text)
        except Exception:
            pass
    if openrouter_key:
        try:
            text = _call_openrouter(openrouter_key, payload)
            return _parse_llm_json(text)
        except Exception:
            pass
    return None


def analyze_configs(
    configs: list[dict], endpoint: str = "", api_key: str = ""
) -> list[dict]:
    """Submit sanitized configs to the LLM API and return findings with analysis.

    Each result dict carries the original ``path``, ``config``, ``risks`` plus an
    ``analysis`` sub-dict with ``blast_radius``, ``severity``, and
    ``hardened_config``. Falls back to offline heuristic analysis when no API key
    is configured or the API call fails.
    """
    results: list[dict] = []

    for entry in configs:
        config = entry.get("config", {})
        risks = entry.get("risks", [])

        analysis = _llm_analysis(config, risks)
        if analysis is None:
            analysis = _heuristic_analysis(config, risks)

        results.append(
            {
                "path": entry.get("path", ""),
                "config": config,
                "risks": risks,
                "analysis": analysis,
            }
        )

    return results

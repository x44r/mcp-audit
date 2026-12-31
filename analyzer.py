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
    """Deterministic offline analysis based on actual risks and config contents.

    Inspects command, args, and env keys inside config['mcpServers'] and writes a
    unique, tailored paragraph for each detected pattern instead of repeating
    boilerplate. Falls back to severity 'low' with server-name confirmation when
    risks is empty.
    """
    servers = config.get("mcpServers", {}) or {}
    server_names = list(servers.keys()) if isinstance(servers, dict) else []

    shell_risks = [r for r in risks if r.get("type") == "risky_shell_execution"]
    secret_risks = [r for r in risks if r.get("type") == "hardcoded_secret"]

    # Gather raw command/args/env values from config for pattern inspection
    all_command_strings: list[str] = []
    all_env_keys: list[str] = []
    all_urls: list[str] = []
    if isinstance(servers, dict):
        for _name, server_cfg in servers.items():
            if not isinstance(server_cfg, dict):
                continue
            cmd = server_cfg.get("command")
            if isinstance(cmd, str):
                all_command_strings.append(cmd)
            args = server_cfg.get("args")
            if isinstance(args, list):
                for a in args:
                    if isinstance(a, str):
                        all_command_strings.append(a)
            env = server_cfg.get("env")
            if isinstance(env, dict):
                all_env_keys.extend(env.keys())
                for v in env.values():
                    if isinstance(v, str):
                        all_command_strings.append(v)

    combined_text = " ".join(all_command_strings).lower()
    server_detail = ""
    if server_names:
        server_detail = f" (servers: {', '.join(server_names)})"

    def _has_any(needles: list[str]) -> bool:
        return any(n in combined_text for n in needles)

    # Determine severity and tailored blast_radius
    if shell_risks:
        severity = "critical"
        parts: list[str] = []

        if _has_any(["curl", "wget", "invoke-webrequest"]):
            parts.append(
                "Remote Payload Execution / Data Exfiltration: an injected prompt can force "
                "the MCP server to download untrusted remote scripts via curl/wget or "
                "Invoke-WebRequest, or exfiltrate local .env and secret files to external "
                "endpoints controlled by the attacker."
            )
        if _has_any(["rm", "del", "-rf"]):
            parts.append(
                "Destructive Host / Filesystem Wiping: an injected prompt can trigger "
                "rm -rf or del operations that delete critical host files, directories, "
                "or production data."
            )
        if _has_any(["postgres://", "mysql://", "mongodb://"]):
            parts.append(
                "Production Database Compromise & Unauthorized Query Execution: the config "
                "contains database connection strings that an attacker could abuse to run "
                "unauthorized queries or exfiltrate database contents."
            )
        if _has_any(["powershell", "cmd", "bash", "sh"]) and not _has_any(
            ["curl", "wget", "invoke-webrequest"]
        ):
            parts.append(
                "Unrestricted Host Shell Escape: the MCP server grants direct shell access "
                f"via {', '.join(sorted(set(n for n in ['powershell','cmd','bash','sh'] if n in combined_text)))} "
                f"on {server_detail.strip()}, allowing an injected prompt to execute "
                "arbitrary host commands with the server's permissions."
            )
        if not parts:
            cmd_detail = "; ".join(
                f"{r.get('key','command')} at {r.get('location','')}" for r in shell_risks
            )
            parts.append(
                f"An attacker who can inject prompts could cause the MCP server(s) to run "
                f"arbitrary shell commands via {cmd_detail}{server_detail}, leading to "
                f"data exfiltration, credential theft, or full host compromise."
            )
        blast_radius = " ".join(parts)

    elif secret_risks:
        severity = "high"
        # Name each exposed credential type
        cred_types: list[str] = []
        for r in secret_risks:
            loc = r.get("location", "").lower()
            key = r.get("key", "").lower()
            combined_loc = f"{loc} {key}"
            if "stripe" in combined_loc:
                cred_types.append("Stripe")
            if "aws" in combined_loc or "access_key" in combined_loc or "secret_access" in combined_loc:
                cred_types.append("AWS")
            if "github" in combined_loc or "ghp_" in combined_loc:
                cred_types.append("GitHub")
            if "slack" in combined_loc or "xoxb" in combined_loc:
                cred_types.append("Slack")
            if "openai" in combined_loc or "sk-" in combined_loc:
                cred_types.append("OpenAI")
            if "database" in combined_loc or "postgres" in combined_loc or "mongodb" in combined_loc:
                cred_types.append("Database")
        if not cred_types:
            cred_types = ["API key/token"]
        unique_creds = []
        for c in cred_types:
            if c not in unique_creds:
                unique_creds.append(c)
        cred_list = ", ".join(unique_creds)
        blast_radius = (
            f"Hardcoded credentials exposed ({cred_list}): an attacker who injects prompts "
            f"can leak these exact tokens through model output or logged responses, gaining "
            f"unauthorized access to the associated external services and data."
        )

    elif not risks:
        severity = "low"
        named_servers = ", ".join(server_names) if server_names else "the configuration"
        blast_radius = (
            f"No risky shell commands or exposed secrets detected. {named_servers} run "
            "safely with least-privilege principles."
        )
    else:
        severity = "medium"
        blast_radius = (
            "Lower-risk findings detected in the configuration. Review flagged items "
            "and apply the hardened config below."
        )

    # Build hardened config from the actual input config
    hardened = json.loads(json.dumps(config))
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


def _llm_analysis(
    config: dict[str, Any],
    risks: list[dict[str, Any]],
    api_key: str = "",
) -> dict[str, Any] | None:
    """Use the provided api_key (from the Streamlit UI box) first, falling back to
    the GEMINI_API_KEY environment variable. Returns None if no key or call fails."""
    effective_key = api_key or os.environ.get("GEMINI_API_KEY")
    openrouter_key = os.environ.get("OPENROUTER_API_KEY")

    payload = json.dumps({"config": config, "risks": risks}, indent=2)

    if effective_key:
        try:
            text = _call_gemini(effective_key, payload)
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

        analysis = _llm_analysis(config, risks, api_key=api_key)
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

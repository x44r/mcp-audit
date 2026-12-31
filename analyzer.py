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

    Each scenario generates a completely unique, tailored blast_radius description
    and severity without needing an API key:
      - curl/wget/Invoke-WebRequest -> critical: Remote Payload Execution & Data Exfiltration
      - bash/sh/powershell/cmd       -> critical: Unrestricted Host Shell Escape
      - only hardcoded secrets       -> high:   Credential Exposure & Lateral Movement
      - 0 risks                      -> low:    Least-Privilege Isolation
    """
    servers = config.get("mcpServers", {}) or {}
    server_names = list(servers.keys()) if isinstance(servers, dict) else []
    server_detail = ""
    if server_names:
        server_detail = f" (servers: {', '.join(server_names)})"

    shell_risks = [r for r in risks if r.get("type") == "risky_shell_execution"]
    secret_risks = [r for r in risks if r.get("type") == "hardcoded_secret"]

    # Gather raw command/args/env values from config for pattern inspection
    all_command_strings: list[str] = []
    all_env_keys: list[str] = []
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
    env_keys_text = " ".join(all_env_keys).lower()
    all_env_values_text = " ".join(
        str(v) for v in (
            env_val
            for server_cfg in (servers.values() if isinstance(servers, dict) else {})
            if isinstance(server_cfg, dict)
            for env_val in (server_cfg.get("env") or {}).values()
            if isinstance(env_val, str)
        )
    ).lower()

    def _has_any(needles: list[str]) -> bool:
        return any(n in combined_text for n in needles)

    # Determine severity and tailored blast_radius (mutually exclusive priority)
    if _has_any(["curl", "wget", "invoke-webrequest"]):
        severity = "critical"
        named_servers = ", ".join(server_names) if server_names else "the MCP server"
        blast_radius = (
            f"Remote Payload Execution & Data Exfiltration on {named_servers}{server_detail}: "
            "an injected prompt can force this MCP server to download untrusted remote scripts "
            "via curl, wget, or Invoke-WebRequest, or exfiltrate local .env and secret files "
            "to external endpoints controlled by the attacker. The shell-based command combined "
            "with network tooling gives an attacker full remote code execution and data theft "
            "capabilities against the host."
        )

    elif _has_any(["bash", "sh", "powershell", "cmd"]):
        severity = "critical"
        shells_found = sorted(
            set(n for n in ["powershell", "cmd", "bash", "sh"] if n in combined_text)
        )
        named_servers = ", ".join(server_names) if server_names else "the MCP server"
        blast_radius = (
            f"Unrestricted Host Shell Escape on {named_servers}{server_detail}: "
            f"the MCP server grants direct shell access via {', '.join(shells_found)}, "
            "allowing an injected prompt to execute arbitrary host commands with the "
            "server's permissions. An attacker can read files, exfiltrate credentials, "
            "install persistence, or pivot laterally across the host."
        )

    elif secret_risks:
        severity = "high"
        # Name each exposed credential type from env keys and values
        cred_types: list[str] = []
        combined_env = f"{env_keys_text} {all_env_values_text}".lower()
        if "stripe" in combined_env:
            cred_types.append("Stripe")
        if "aws" in combined_env or "access_key" in combined_env or "secret_access" in combined_env:
            cred_types.append("AWS")
        if "github" in combined_env or "ghp_" in combined_env:
            cred_types.append("GitHub")
        if "slack" in combined_env or "xoxb" in combined_env:
            cred_types.append("Slack")
        if "openai" in combined_env or "sk-" in combined_env:
            cred_types.append("OpenAI")
        if "database" in combined_env or "postgres" in combined_env or "mongodb" in combined_env:
            cred_types.append("Database")
        if not cred_types:
            cred_types = ["API key/token"]
        unique_creds = []
        for c in cred_types:
            if c not in unique_creds:
                unique_creds.append(c)
        cred_list = ", ".join(unique_creds)
        named_servers = ", ".join(server_names) if server_names else "the MCP server"
        blast_radius = (
            f"Credential Exposure & Lateral Movement on {named_servers}{server_detail}: "
            f"hardcoded credentials ({cred_list}) are exposed in env fields. An attacker "
            "who injects prompts can leak these exact tokens through model output or logged "
            "responses, gaining unauthorized access to the associated external services and "
            "using them for lateral movement across cloud accounts."
        )

    elif not risks:
        severity = "low"
        named_servers = ", ".join(server_names) if server_names else "the configuration"
        blast_radius = (
            f"Least-Privilege Isolation confirmed for {named_servers}: zero findings. "
            "No risky shell commands or exposed secrets detected — this configuration "
            "follows least-privilege principles and presents minimal blast radius."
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
